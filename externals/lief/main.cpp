#include <LIEF/ELF.hpp>
#include <LIEF/MachO.hpp>
#include <LIEF/json.hpp>
#include <iostream>
#include <sstream>
#include <sys/types.h>

extern "C" pid_t getpid() { return 1; }
#include "json.hpp"

using json = nlohmann::json;

std::string hex(uint64_t value) {
  std::ostringstream stream;
  stream << "0x" << std::hex << value;
  return stream.str();
}

std::string permissions(bool read, bool write, bool execute) {
  std::string value = "---";
  if (read) value[0] = 'r';
  if (write) value[1] = 'w';
  if (execute) value[2] = 'x';
  return value;
}

template<class T> json symbols(const T& values) {
  auto result = json::array();
  for (const auto& value : values) {
    result.push_back({{"name",value.name()}, {"address",hex(value.value())}, {"size",value.size()}});
  }
  return result;
}

template<class T> json common(const T& binary, const std::string& format, const std::string& arch) {
  return {{"info", {{"format",format}, {"arch",arch}, {"entry",hex(binary.entrypoint())}, {"base",hex(binary.imagebase())}, {"pie",binary.is_pie()}, {"nx",binary.has_nx()}}},
    {"functions",symbols(binary.functions())}, {"symbols",symbols(binary.symbols())},
    {"exports",symbols(binary.exported_symbols())}, {"sections",json::array()},
    {"segments",json::array()}, {"libraries",json::array()}, {"imports",json::array()},
    {"relocations",json::array()}};
}

json macho(const LIEF::MachO::Binary& binary) {
  auto result = common(binary,"Mach-O",LIEF::MachO::to_string(binary.header().cpu_type()));
  result["info"]["slice_offset"] = binary.fat_offset();
  result["info"]["flags"] = binary.header().flags();
  result["info"]["cpu_subtype"] = binary.header().cpu_subtype();
  result["info"]["file_type"] = LIEF::MachO::to_string(binary.header().file_type());
  result["symbols"] = json::array();
  for (const auto& symbol : binary.symbols()) result["symbols"].push_back({{"name",symbol.name()}, {"address",hex(symbol.value())}, {"raw_type",symbol.raw_type()}});
  for (const auto& segment : binary.segments()) {
    auto flags = segment.init_protection();
    auto p = permissions(flags & 1, flags & 2, flags & 4);
    result["segments"].push_back({{"name",segment.name()}, {"address",hex(segment.virtual_address())}, {"size",segment.virtual_size()}, {"offset",binary.fat_offset()+segment.file_offset()}, {"file_size",segment.file_size()}, {"permissions",p}});
    for (const auto& section : segment.sections()) {
      result["sections"].push_back({{"name",section.name()}, {"segment",segment.name()}, {"address",hex(section.virtual_address())}, {"size",section.size()}, {"offset",binary.fat_offset()+section.offset()}, {"file_size",section.content().size()}, {"permissions",p}, {"flags",section.flags()}});
    }
  }
  for (const auto& library : binary.libraries()) result["libraries"].push_back(library.name());
  for (const auto& binding : binary.bindings()) {
    result["imports"].push_back({{"name",binding.has_symbol()?binding.symbol()->name():""}, {"address",hex(binding.address())}, {"library",binding.has_library()?binding.library()->name():""}, {"addend",binding.addend()}});
  }
  for (const auto& relocation : binary.relocations()) {
    result["relocations"].push_back({{"address",hex(relocation.address())}, {"type",relocation.type()}, {"size",relocation.size()}});
  }
  result["commands"] = json::array();
  for (const auto& command : binary.commands()) {
    auto fields = json::parse(LIEF::to_json(command));
    if (LIEF::MachO::CodeSignature::classof(&command)) {
      const auto& signature = static_cast<const LIEF::MachO::CodeSignature&>(command);
      fields["data_offset"] = binary.fat_offset() + signature.data_offset();
      fields["data_size"] = signature.data_size();
    }
    if (LIEF::MachO::EncryptionInfo::classof(&command)) fields["crypt_id"] = static_cast<const LIEF::MachO::EncryptionInfo&>(command).crypt_id();
    fields.erase("data_hash");
    fields.erase("content_hash");
    if (LIEF::MachO::SegmentCommand::classof(&command)) {
      const auto* segment = static_cast<const LIEF::MachO::SegmentCommand*>(&command);
      fields["name"] = segment->name();
      fields["sections"] = json::array();
      for (const auto& section : segment->sections()) {
        auto value = json::parse(LIEF::to_json(section));
        value.erase("content_hash");
        fields["sections"].push_back(std::move(value));
      }
    }
    result["commands"].push_back({{"type",LIEF::MachO::to_string(command.command())}, {"offset",command.command_offset()}, {"size",command.size()}, {"fields",std::move(fields)}});
  }
  return result;
}

json elf(const LIEF::ELF::Binary& binary) {
  auto result = common(binary,"ELF",LIEF::ELF::to_string(binary.header().machine_type()));
  result["info"]["file_type"] = LIEF::ELF::to_string(binary.header().file_type());
  result["dynamic"] = json::array();
  result["notes"] = json::array();
  for (const auto& note : binary.notes()) {
    if (note.name() == "GNU" && note.type() == LIEF::ELF::Note::TYPE::GNU_PROPERTY_TYPE_0)
      result["notes"].push_back({{"description", note.description()}});
  }
  result["info"]["abi"] = LIEF::ELF::to_string(binary.header().identity_os_abi());
  result["info"]["class"] = LIEF::ELF::to_string(binary.header().identity_class());
  result["info"]["endian"] = LIEF::ELF::to_string(binary.header().identity_data());
  for (const auto& segment : binary.segments()) {
    auto flags = static_cast<uint32_t>(segment.flags());
    result["segments"].push_back({{"name",LIEF::ELF::to_string(segment.type())}, {"address",hex(segment.virtual_address())}, {"size",segment.virtual_size()}, {"offset",segment.file_offset()}, {"file_size",segment.physical_size()}, {"permissions",permissions(flags&4,flags&2,flags&1)}});
  }
  for (const auto& section : binary.sections()) {
    auto flags=section.flags();
    result["sections"].push_back({{"name",section.name()}, {"address",hex(section.virtual_address())}, {"size",section.size()}, {"offset",section.offset()}, {"file_size",section.content().size()}, {"permissions",permissions(flags&2,flags&1,flags&4)}, {"flags",flags}, {"type",LIEF::ELF::to_string(section.type())}, {"alignment",section.alignment()}});
  }
  result["imports"]=symbols(binary.imported_symbols());
  for (const auto& entry : binary.dynamic_entries()) {
    json value = {{"tag",LIEF::ELF::to_string(entry.tag())}, {"value",entry.value()}};
    if (entry.tag() == LIEF::ELF::DynamicEntry::TAG::RPATH) value["path"] = static_cast<const LIEF::ELF::DynamicEntryRpath&>(entry).rpath();
    if (entry.tag() == LIEF::ELF::DynamicEntry::TAG::RUNPATH) value["path"] = static_cast<const LIEF::ELF::DynamicEntryRunPath&>(entry).runpath();
    result["dynamic"].push_back(value);
    if (entry.tag() == LIEF::ELF::DynamicEntry::TAG::NEEDED) result["libraries"].push_back(static_cast<const LIEF::ELF::DynamicEntryLibrary&>(entry).name());
  }
  for (const auto& relocation : binary.relocations()) {
    result["relocations"].push_back({{"address",hex(relocation.address())}, {"type",LIEF::ELF::to_string(relocation.type())}, {"name",relocation.has_symbol()?relocation.symbol()->name():""}, {"addend",relocation.addend()}});
  }
  return result;
}

int main(int argc, char** argv) {
  const bool all = argc > 1 && std::string(argv[1]) == "--all";
  const std::string path="/work/input";
  if (LIEF::ELF::is_elf(path)) {
    auto binary=LIEF::ELF::Parser::parse(path);
    if (binary) { std::cout << (all ? json{{"slices",json::array({elf(*binary)})}} : elf(*binary)).dump() << std::endl; return 0; }
  } else if (LIEF::MachO::is_macho(path)) {
    auto fat=LIEF::MachO::Parser::parse(path);
    if (fat && fat->size()) {
      if (all) { auto slices=json::array(); for (const auto& slice : *fat) slices.push_back(macho(slice)); std::cout << json{{"slices",slices}}.dump() << std::endl; return 0; }
      auto* binary=fat->at(0);
      for (auto& slice : *fat) {
        if (slice.header().cpu_type()==LIEF::MachO::Header::CPU_TYPE::ARM64) { binary=&slice; break; }
      }
      std::cout << macho(*binary).dump() << std::endl; return 0;
    }
  }
  std::cerr << "Unsupported or malformed executable: expected Mach-O or ELF";
  return 1;
}
