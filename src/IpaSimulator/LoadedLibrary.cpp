// LoadedLibrary.cpp: Implementation of class `LoadedLibrary` and its
// descendants.

#include "ipasim/LoadedLibrary.hpp"

#include "ipasim/DynamicLoader.hpp"
#include "ipasim/IpaSimulator.hpp"

using namespace ipasim;
using namespace std;

DylibSymbolIterator DylibSymbolIterator::begin() {
  return DylibSymbolIterator(RVA, Symbols.begin()).next();
}

DylibSymbolIterator &DylibSymbolIterator::next() {
  while (Symbols != Symbols.end() && Symbols->value() != RVA)
    ++Symbols;
  return *this;
}

DylibSymbolIterator &DylibSymbolIterator::operator++() {
  ++Symbols;
  return next();
}

bool DylibSymbolIterator::operator!=(const DylibSymbolIterator &Other) {
  return Symbols != Other.Symbols;
}

LIEF::MachO::Symbol &DylibSymbolIterator::operator*() { return *Symbols; }

bool LoadedLibrary::isInRange(uint64_t Addr) {
  return StartAddress <= Addr && Addr < StartAddress + Size;
}

void LoadedLibrary::checkInRange(uint64_t Addr) {
  if (!isInRange(Addr))
    Log.error() << "address " << Addr << " out of range" << Log.end();
}

void LoadedDylib::indexSymbols() {
  using namespace LIEF::MachO;

  SymbolsIndexed = true;
  for (Symbol &Sym : Bin.symbols())
    // `emplace` keeps the first occurrence, mirroring LIEF's `get_symbol`.
    Symbols.emplace(Sym.name(), Sym.value());
}

uint64_t LoadedDylib::findSymbol(DynamicLoader &DL, const string &Name) {
  using namespace LIEF::MachO;

  if (!SymbolsIndexed)
    indexSymbols();

  auto It = Symbols.find(Name);
  if (It != Symbols.end())
    return StartAddress + It->second;

  // Try also re-exported libraries.
  for (DylibCommand &Lib : Bin.libraries()) {
    if (Lib.command() != LOAD_COMMAND_TYPES::LC_REEXPORT_DYLIB)
      continue;

    LoadedLibrary *LL = DL.load(Lib.name());
    if (!LL)
      continue;

    // If the target library is DLL, it doesn't have underscore prefixes, so
    // we need to remove it.
    uint64_t SymAddr;
    if (!LL->hasUnderscorePrefix() && !Name.empty() && Name[0] == '_')
      SymAddr = LL->findSymbol(DL, Name.substr(1));
    else
      SymAddr = LL->findSymbol(DL, Name);

    if (SymAddr)
      return SymAddr;
  }
  return 0;
}

uint64_t LoadedDll::findSymbol(DynamicLoader &DL, const string &Name) {
  return (uint64_t)GetProcAddress(Ptr, Name.c_str());
}

DylibSymbolIterator LoadedDylib::lookup(uint64_t Addr) {
  uint64_t RVA = Addr - StartAddress;
  return DylibSymbolIterator(RVA, Bin.exported_symbols());
}
