// Emulator.hpp: Definition of class `Emulator`.

#ifndef IPASIM_EMULATOR_HPP
#define IPASIM_EMULATOR_HPP

#include <memory>
#include <unicorn/unicorn.h>
#include <utility>
#include <vector>

namespace ipasim {

class DynamicLoader;

namespace hooks {

template <typename T, typename F> struct FunctionHelper;

// Template helper used in `Emulator::hook`.
template <typename T, typename RetTy, typename... ArgTys>
struct FunctionHelper<T, RetTy(ArgTys...)> {
  using F = RetTy(ArgTys...);

  struct DataTy {
    T *Instance;
    F T::*Handler; // `F T::*` is a member pointer
  };

  static RetTy hook(uc_engine *, ArgTys... Args, void *Data) {
    auto *D = reinterpret_cast<DataTy *>(Data);
    return (D->Instance->*(D->Handler))(Args...);
  }
};

} // namespace hooks

// Wraps an instance of the Unicorn emulator. Automatically reports errors.
class Emulator {
public:
  Emulator(DynamicLoader &Dyld)
      : UC(initUC()), Dyld(Dyld), IgnoreError(false) {}
  Emulator(const Emulator &) = delete;
  Emulator(Emulator &&E)
      : UC(nullptr), Dyld(E.Dyld), IgnoreError(E.IgnoreError),
        HookData(std::move(E.HookData)) {
    std::swap(UC, E.UC);
  }
  ~Emulator();

  uint32_t readReg(uc_arm_reg RegId);
  void writeReg(uc_arm_reg RegId, uint32_t Value);
  void mapMemory(uint64_t Addr, uint64_t Size, uc_prot Perms);
  void start(uint64_t Addr);
  void stop();
  template <typename F>
  void hook(uc_hook_type Type, F *Handler, void *Instance) {
    hook(Type, reinterpret_cast<void *>(Handler), Instance);
  }
  void hook(uc_hook_type Type, void *Handler, void *Instance);
  template <typename T, typename F>
  void hook(uc_hook_type Type, F T::*Handler, T *Instance) {
    using Helper = hooks::FunctionHelper<T, F>;
    // Keep the hook data alive for the lifetime of the emulator (previously,
    // it was allocated with `new` and never freed).
    auto Data = std::make_shared<typename Helper::DataTy>(
        typename Helper::DataTy{Instance, Handler});
    HookData.push_back(Data);
    hook(Type, Helper::hook, Data.get());
  }
  // Won't report the next error.
  void ignoreNextError();

private:
  uc_engine *UC;
  DynamicLoader &Dyld;
  bool IgnoreError;
  std::vector<std::shared_ptr<void>> HookData; // Owned data of member hooks

  static uc_engine *initUC();
  static void callUCStatic(uc_err Err);
  void callUC(uc_err Err);
};

} // namespace ipasim

// !defined(IPASIM_EMULATOR_HPP)
#endif
