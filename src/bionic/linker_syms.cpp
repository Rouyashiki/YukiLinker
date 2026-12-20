// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "linker_syms.hpp"

#include <errno.h>
#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

#include "../internal/elf_arch.hpp"
#include "bionic_internal.hpp"

namespace yukilinker::bionic::detail {
namespace {

inline uintptr_t elf_runtime_address(ElfW(Addr) load_bias, ElfW(Addr) value) noexcept {
  return static_cast<uintptr_t>(load_bias + value);
}

inline uintptr_t elf_load_bias(uintptr_t mapped, ElfW(Addr) value) noexcept {
  return static_cast<uintptr_t>(static_cast<ElfW(Addr)>(mapped) - value);
}

inline unsigned elf_st_type(unsigned char info) noexcept {
#if UINTPTR_MAX == UINT64_MAX
  return ELF64_ST_TYPE(info);
#else
  return ELF32_ST_TYPE(info);
#endif
}

inline unsigned elf_st_bind(unsigned char info) noexcept {
#if UINTPTR_MAX == UINT64_MAX
  return ELF64_ST_BIND(info);
#else
  return ELF32_ST_BIND(info);
#endif
}

}  // namespace

LinkerSyms::~LinkerSyms() {
  if (map_ != MAP_FAILED && map_ != nullptr) munmap(map_, map_sz_);
}

bool LinkerSyms::init() noexcept {
  return find_linker_base() && map_and_parse() && symtab_ != nullptr && strtab_ != nullptr;
}

bool LinkerSyms::init_runtime(const ProcMaps& maps, yukilinker_c_bionic_failure& failure) noexcept {
  maps_ = &maps;
  failure_ = &failure;
  failure = {YUKILINKER_C_BIONIC_STAGE_LINKER, YUKILINKER_C_BIONIC_INVALID_ELF, 0};
  return find_linker_base() && map_and_parse();
}

namespace {

[[nodiscard]] bool is_allowed_lto_suffix(const char* suffix) noexcept {
  if (suffix == nullptr) return false;
  while (*suffix != '\0') {
    if (strncmp(suffix, ".__uniq.", 8) == 0) {
      suffix += 8;
    } else if (strncmp(suffix, ".llvm.", 6) == 0) {
      suffix += 6;
    } else {
      return false;
    }
    if (*suffix == '\0' || *suffix == '.') return false;
    while ((*suffix >= '0' && *suffix <= '9') || (*suffix >= 'a' && *suffix <= 'f') ||
           (*suffix >= 'A' && *suffix <= 'F')) {
      ++suffix;
    }
    if (*suffix != '\0' && *suffix != '.') return false;
  }
  return true;
}

}  // namespace

uintptr_t LinkerSyms::find(const char* prefix) const noexcept {
  if (prefix == nullptr || symtab_ == nullptr || strtab_ == nullptr) return 0;
  const size_t plen = strlen(prefix);
  for (size_t i = 0; i < sym_cnt_; ++i) {
    const ElfW(Sym) & s = symtab_[i];
    if (s.st_name == 0 || s.st_name >= strtab_sz_ || s.st_value == 0 || s.st_shndx == SHN_UNDEF ||
        s.st_shndx >= SHN_LORESERVE)
      continue;
    const char* name = strtab_ + s.st_name;
    if (memchr(name, '\0', strtab_sz_ - s.st_name) == nullptr || strncmp(name, prefix, plen) != 0)
      continue;
    const char* suffix = name + plen;
    if (!is_allowed_lto_suffix(suffix)) continue;
    const uintptr_t address = elf_runtime_address(static_cast<ElfW(Addr)>(load_bias_), s.st_value);
    const uintptr_t mapped_address = code_address(address);
    if (runtime_contains(mapped_address)) return address;
  }
  return 0;
}

uintptr_t LinkerSyms::find_exact(const char* name, uint64_t& file_offset) const noexcept {
  if (failure_ != nullptr) failure_->error = YUKILINKER_C_BIONIC_SYMBOL_UNAVAILABLE;
  if (name == nullptr || maps_ == nullptr || symtab_ == nullptr || strtab_ == nullptr) return 0;
  uintptr_t result = 0;
  size_t matches = 0;
  for (size_t i = 0; i < sym_cnt_; ++i) {
    const ElfW(Sym) & symbol = symtab_[i];
    if (symbol.st_name >= strtab_sz_) return 0;
    const char* candidate = strtab_ + symbol.st_name;
    if (memchr(candidate, '\0', strtab_sz_ - symbol.st_name) == nullptr) return 0;
    if (strcmp(candidate, name) != 0 || symbol.st_shndx == SHN_UNDEF) continue;
    if (++matches > 1) {
      if (failure_ != nullptr) failure_->error = YUKILINKER_C_BIONIC_SYMBOL_AMBIGUOUS;
      return 0;
    }
    if (elf_st_type(symbol.st_info) != STT_FUNC || elf_st_bind(symbol.st_info) != STB_GLOBAL ||
        (symbol.st_other & 3) != STV_DEFAULT || symbol.st_shndx >= SHN_LORESERVE ||
        symbol.st_value == 0 || !add_address(load_bias_, symbol.st_value, result))
      return 0;
    const uintptr_t code = code_address(result);
    if (code % instruction_size(result) != 0) return 0;
    bool executable = false;
    for (size_t j = 0; j < runtime_phnum_; ++j) {
      const auto& ph = runtime_phdr_[j];
      uintptr_t start = 0;
      if (ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0 ||
          !add_address(load_bias_, ph.p_vaddr, start) || code < start)
        continue;
      const uint64_t relative = code - start;
      const uint64_t bytes = symbol.st_size != 0 ? symbol.st_size : instruction_size(result);
      if (relative > ph.p_filesz || bytes > ph.p_filesz - relative ||
          relative > UINT64_MAX - ph.p_offset || bytes > SIZE_MAX)
        continue;
      const uint64_t offset = ph.p_offset + relative;
      executable =
          mapped_range(*maps_, code, static_cast<size_t>(bytes), PROT_EXEC, &identity_, &offset);
      if (executable) {
        file_offset = offset;
        break;
      }
    }
    if (!executable) return 0;
  }
  if (matches == 1 && failure_ != nullptr) failure_->error = YUKILINKER_C_BIONIC_NONE;
  return result;
}

bool LinkerSyms::runtime_object(yukilinker_c_bionic_object& out) const noexcept {
  const size_t len = strnlen(path_, sizeof(path_));
  if (len >= sizeof(out.path)) return false;
  memcpy(out.path, path_, len);
  out.path[len] = '\0';
  out.identity = identity_;
  out.bias = load_bias_;
  out.base = runtime_base_;
  return true;
}

bool LinkerSyms::file_range_valid(uint64_t offset, uint64_t size, size_t file_size) noexcept {
  return offset <= file_size && size <= file_size - offset;
}

bool LinkerSyms::valid_ident(const unsigned char* ident) noexcept {
  return memcmp(ident, ELFMAG, SELFMAG) == 0 &&
         ident[EI_CLASS] == (sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32) &&
         ident[EI_DATA] == ELFDATA2LSB && ident[EI_VERSION] == EV_CURRENT;
}

bool LinkerSyms::valid_machine(ElfW(Half) machine) noexcept {
  return machine == yukilinker::internal::arch::kMachine;
}

bool LinkerSyms::runtime_contains(uintptr_t address) const noexcept {
  for (size_t i = 0; i < runtime_phnum_; ++i) {
    const ElfW(Phdr) & ph = runtime_phdr_[i];
    if (ph.p_type != PT_LOAD) continue;
    const uintptr_t start = elf_runtime_address(static_cast<ElfW(Addr)>(load_bias_), ph.p_vaddr);
    if (ph.p_memsz > UINTPTR_MAX - start) continue;
    if (address >= start && address < start + ph.p_memsz) return true;
  }
  return false;
}

bool LinkerSyms::runtime_phdr_matches(const ElfW(Ehdr) * eh,
                                      const ElfW(Phdr) * phdr) const noexcept {
  if (eh->e_phnum != runtime_phnum_) return false;
  for (size_t i = 0; i < runtime_phnum_; ++i) {
    const ElfW(Phdr) & a = runtime_phdr_[i];
    const ElfW(Phdr) & b = phdr[i];
    if (a.p_type != b.p_type || a.p_flags != b.p_flags || a.p_offset != b.p_offset ||
        a.p_vaddr != b.p_vaddr || a.p_filesz != b.p_filesz || a.p_memsz != b.p_memsz ||
        a.p_align != b.p_align)
      return false;
  }
  return true;
}

bool LinkerSyms::find_linker_base() noexcept {
  constexpr uint64_t kMaxProgramHeaderBytes = 64ULL * 1024ULL;
  const uintptr_t linker_base = static_cast<uintptr_t>(getauxval(AT_BASE));
  if (linker_base == 0) return false;

  runtime_base_ = linker_base;
  if (linker_base % alignof(ElfW(Ehdr)) != 0) return false;
  if (maps_ != nullptr && !mapped_range(*maps_, linker_base, sizeof(ElfW(Ehdr)), PROT_READ))
    return false;

  const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(linker_base);
  if (!valid_ident(eh->e_ident) || !valid_machine(eh->e_machine) || eh->e_type != ET_DYN ||
      eh->e_version != EV_CURRENT || eh->e_ehsize != sizeof(ElfW(Ehdr)) ||
      eh->e_phentsize != sizeof(ElfW(Phdr)) || eh->e_phnum == 0 || eh->e_phnum > 128 ||
      eh->e_phoff % alignof(ElfW(Phdr)) != 0 || eh->e_phoff > kMaxProgramHeaderBytes ||
      static_cast<uint64_t>(eh->e_phnum) * sizeof(ElfW(Phdr)) >
          kMaxProgramHeaderBytes - eh->e_phoff ||
      eh->e_phoff > UINTPTR_MAX - linker_base)
    return false;

  runtime_phdr_ = reinterpret_cast<const ElfW(Phdr)*>(linker_base + eh->e_phoff);
  runtime_phnum_ = eh->e_phnum;
  if (maps_ != nullptr && !mapped_range(*maps_, reinterpret_cast<uintptr_t>(runtime_phdr_),
                                        runtime_phnum_ * sizeof(ElfW(Phdr)), PROT_READ))
    return false;
  for (size_t i = 0; i < runtime_phnum_; ++i) {
    const ElfW(Phdr) & ph = runtime_phdr_[i];
    if (ph.p_type != PT_LOAD) continue;
    if (maps_ != nullptr && (ph.p_offset != 0 || ph.p_vaddr > linker_base ||
                             ph.p_filesz < sizeof(ElfW(Ehdr)) || ph.p_filesz > ph.p_memsz))
      return false;
    const uintptr_t mapped = elf_runtime_address(static_cast<ElfW(Addr)>(linker_base),
                                                 static_cast<ElfW(Addr)>(ph.p_offset));
    load_bias_ = elf_load_bias(mapped, ph.p_vaddr);
    break;
  }
  if (load_bias_ == 0) return false;

  const uintptr_t main_phdr_addr = static_cast<uintptr_t>(getauxval(AT_PHDR));
  const size_t main_phnum = static_cast<size_t>(getauxval(AT_PHNUM));
  const size_t main_phent = static_cast<size_t>(getauxval(AT_PHENT));
  if (main_phdr_addr == 0 || main_phnum == 0 || main_phnum > 128 ||
      main_phent != sizeof(ElfW(Phdr)) || main_phdr_addr % alignof(ElfW(Phdr)) != 0)
    return false;
  if (maps_ != nullptr &&
      !mapped_range(*maps_, main_phdr_addr, main_phnum * sizeof(ElfW(Phdr)), PROT_READ))
    return false;

  const auto* main_phdr = reinterpret_cast<const ElfW(Phdr)*>(main_phdr_addr);
  uintptr_t main_bias = 0;
  bool have_main_bias = false;
  const ElfW(Phdr)* interp_phdr = nullptr;
  for (size_t i = 0; i < main_phnum; ++i) {
    if (main_phdr[i].p_type == PT_PHDR) {
      if (maps_ != nullptr && main_phdr[i].p_vaddr > main_phdr_addr) return false;
      main_bias = elf_load_bias(main_phdr_addr, main_phdr[i].p_vaddr);
      have_main_bias = true;
    } else if (main_phdr[i].p_type == PT_INTERP) {
      interp_phdr = &main_phdr[i];
    }
  }
  if (!have_main_bias || interp_phdr == nullptr || interp_phdr->p_filesz < 2 ||
      interp_phdr->p_filesz > sizeof(path_))
    return false;

  bool interp_mapped = false;
  for (size_t i = 0; i < main_phnum; ++i) {
    const ElfW(Phdr) & ph = main_phdr[i];
    if (ph.p_type != PT_LOAD || interp_phdr->p_vaddr < ph.p_vaddr) continue;
    const uint64_t relative = interp_phdr->p_vaddr - ph.p_vaddr;
    if (relative <= ph.p_memsz && interp_phdr->p_filesz <= ph.p_memsz - relative) {
      interp_mapped = true;
      break;
    }
  }
  if (!interp_mapped) return false;

  uintptr_t interp_address = 0;
  if (maps_ != nullptr && (!add_address(main_bias, interp_phdr->p_vaddr, interp_address) ||
                           !mapped_range(*maps_, interp_address, interp_phdr->p_filesz, PROT_READ)))
    return false;

  const char* interp = reinterpret_cast<const char*>(
      elf_runtime_address(static_cast<ElfW(Addr)>(main_bias), interp_phdr->p_vaddr));
  const size_t path_len = strnlen(interp, interp_phdr->p_filesz);
  if (path_len == 0 || path_len >= interp_phdr->p_filesz || path_len >= sizeof(path_) ||
      interp[0] != '/')
    return false;
  memcpy(path_, interp, path_len + 1);
  return true;
}

bool LinkerSyms::map_and_parse() noexcept {
  const int fd = open(path_, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (failure_ != nullptr) failure_->system_error = errno;
    return false;
  }
  struct stat st{};
  const int stat_result = fstat(fd, &st);
  if (stat_result != 0 || st.st_size < 0 ||
      static_cast<uint64_t>(st.st_size) < sizeof(ElfW(Ehdr)) ||
      static_cast<uint64_t>(st.st_size) > SIZE_MAX) {
    if (failure_ != nullptr && stat_result != 0) failure_->system_error = errno;
    close(fd);
    return false;
  }
  map_sz_ = static_cast<size_t>(st.st_size);
  if (maps_ != nullptr) {
    identity_ = {static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino)};
    const uint64_t zero = 0;
    if (!S_ISREG(st.st_mode) ||
        !mapped_range(*maps_, runtime_base_, sizeof(ElfW(Ehdr)), PROT_READ, &identity_, &zero)) {
      failure_->error = YUKILINKER_C_BIONIC_IDENTITY_MISMATCH;
      close(fd);
      return false;
    }
  }
  map_ = mmap(nullptr, map_sz_, PROT_READ, MAP_PRIVATE, fd, 0);
  if (map_ == MAP_FAILED && failure_ != nullptr) failure_->system_error = errno;
  close(fd);
  if (map_ == MAP_FAILED) return false;

  const auto* base = static_cast<const uint8_t*>(map_);
  const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(base);
  if (!valid_ident(eh->e_ident) || !valid_machine(eh->e_machine) || eh->e_type != ET_DYN ||
      eh->e_version != EV_CURRENT || eh->e_ehsize != sizeof(ElfW(Ehdr)) ||
      eh->e_phentsize != sizeof(ElfW(Phdr)) || eh->e_phnum == 0 || eh->e_phnum > 128 ||
      eh->e_phoff % alignof(ElfW(Phdr)) != 0 ||
      !file_range_valid(eh->e_phoff, static_cast<uint64_t>(eh->e_phnum) * sizeof(ElfW(Phdr)),
                        map_sz_) ||
      eh->e_shentsize != sizeof(ElfW(Shdr)) || eh->e_shnum == 0 ||
      eh->e_shoff % alignof(ElfW(Shdr)) != 0 ||
      !file_range_valid(eh->e_shoff, static_cast<uint64_t>(eh->e_shnum) * sizeof(ElfW(Shdr)),
                        map_sz_))
    return false;

  const auto* ph = reinterpret_cast<const ElfW(Phdr)*>(base + eh->e_phoff);
  if (maps_ != nullptr) {
    const uint64_t offset = eh->e_phoff;
    if (!mapped_range(*maps_, reinterpret_cast<uintptr_t>(runtime_phdr_),
                      runtime_phnum_ * sizeof(ElfW(Phdr)), PROT_READ, &identity_, &offset))
      return false;
    for (size_t i = 0; i < eh->e_phnum; ++i) {
      uintptr_t start = 0;
      uintptr_t end = 0;
      if (ph[i].p_type == PT_LOAD &&
          (ph[i].p_filesz > ph[i].p_memsz ||
           (ph[i].p_align > 1 &&
            ((ph[i].p_align & (ph[i].p_align - 1)) != 0 ||
             ph[i].p_offset % ph[i].p_align != ph[i].p_vaddr % ph[i].p_align)) ||
           !file_range_valid(ph[i].p_offset, ph[i].p_filesz, map_sz_) ||
           !add_address(load_bias_, ph[i].p_vaddr, start) ||
           !add_address(start, ph[i].p_memsz, end)))
        return false;
    }
  }
  if (!runtime_phdr_matches(eh, ph)) return false;

  const auto* sh = reinterpret_cast<const ElfW(Shdr)*>(base + eh->e_shoff);
  const ElfW(Word) table_type = maps_ != nullptr ? SHT_DYNSYM : SHT_SYMTAB;
  if (maps_ != nullptr) {
    size_t tables = 0;
    for (size_t i = 0; i < eh->e_shnum; ++i) tables += sh[i].sh_type == SHT_DYNSYM ? 1 : 0;
    if (tables != 1) return false;
  }
  for (size_t i = 0; i < eh->e_shnum; ++i) {
    if (sh[i].sh_type != table_type) continue;
    if (sh[i].sh_link >= eh->e_shnum || sh[i].sh_entsize != sizeof(ElfW(Sym)) ||
        sh[i].sh_size % sizeof(ElfW(Sym)) != 0 || sh[i].sh_offset % alignof(ElfW(Sym)) != 0 ||
        !file_range_valid(sh[i].sh_offset, sh[i].sh_size, map_sz_))
      return false;
    const ElfW(Shdr) & str = sh[sh[i].sh_link];
    if (str.sh_type != SHT_STRTAB || str.sh_size == 0 ||
        !file_range_valid(str.sh_offset, str.sh_size, map_sz_))
      return false;
    symtab_ = reinterpret_cast<const ElfW(Sym)*>(base + sh[i].sh_offset);
    sym_cnt_ = sh[i].sh_size / sizeof(ElfW(Sym));
    strtab_ = reinterpret_cast<const char*>(base + str.sh_offset);
    strtab_sz_ = str.sh_size;
    return strtab_[0] == '\0' && strtab_[strtab_sz_ - 1] == '\0';
  }
  return false;
}

bool resolve_loader(const ProcMaps& maps, yukilinker_c_bionic_loader_api& api,
                    yukilinker_c_bionic_failure& failure) noexcept {
  api = {};
  LinkerSyms symbols;
  if (!symbols.init_runtime(maps, failure)) return false;
  const uintptr_t open_fn = symbols.find_exact("__loader_android_dlopen_ext", api.file_offsets[0]);
  if (open_fn == 0) return false;
  const uintptr_t iterate_fn = symbols.find_exact("__loader_dl_iterate_phdr", api.file_offsets[1]);
  if (iterate_fn == 0) return false;
  const uintptr_t address_fn = symbols.find_exact("__loader_dladdr", api.file_offsets[2]);
  if (address_fn == 0) return false;
  const uintptr_t lookup_fn = symbols.find_exact("__loader_dlsym", api.file_offsets[3]);
  if (lookup_fn == 0) return false;
  const uintptr_t lookup_ver_fn = symbols.find_exact("__loader_dlvsym", api.file_offsets[4]);
  if (lookup_ver_fn == 0) return false;
  if (!symbols.runtime_object(api.linker)) {
    failure = {YUKILINKER_C_BIONIC_STAGE_LINKER, YUKILINKER_C_BIONIC_MAPS_UNAVAILABLE, ENOMEM};
    return false;
  }
  api.open = reinterpret_cast<yukilinker_c_bionic_open_ext>(open_fn);
  api.iterate = reinterpret_cast<yukilinker_c_bionic_iterate>(iterate_fn);
  api.address_info = reinterpret_cast<yukilinker_c_bionic_address_info>(address_fn);
  api.lookup = reinterpret_cast<yukilinker_c_bionic_lookup>(lookup_fn);
  api.lookup_version = reinterpret_cast<yukilinker_c_bionic_lookup_version>(lookup_ver_fn);
  failure = {YUKILINKER_C_BIONIC_STAGE_LINKER, YUKILINKER_C_BIONIC_NONE, 0};
  return true;
}

}  // namespace yukilinker::bionic::detail
