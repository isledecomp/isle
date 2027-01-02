#ifndef DECOMP_PAD_H
#define DECOMP_PAD_H

// VC++ 4.2 generates different code for the same function depending on how much it has seen before it. A file that is
// spelled like the original can still need filler to match, in place of declarations and functions we do not know.
//
// DECOMP_PAD(id, a, b, c) declares abc names that nothing uses.
// DECOMP_PAD_CALLS(id, a, b) defines a function with ab inlined calls. Nothing calls it, so the linker drops it.
// DECOMP_PAD_CALLER(id) and DECOMP_PAD_MORE_CALLS(id, caller, a, b, c, d) are for larger steps with fewer names: each of the
// ab calls contains nine more, cd are plain.
// DECOMP_PAD_INLINE(id, a, b, call) does the same with ab times an existing inline call, between the inline functions of a
// header. Only a file with DECOMP_PAD_EMIT, which takes their addresses, compiles them.
//
// A line like #undef PADAAA_FILLER does nothing but make the compiler remember the name. That moves the classes behind it in
// its memory, and it writes the vtables in the order of those addresses. Only the length of the name matters.

// clang-format off
#define DECOMP_PAD_NAME(p) class p;
#define DECOMP_PAD_0(p, f)
#define DECOMP_PAD_1(p, f) f(p##0)
#define DECOMP_PAD_2(p, f) DECOMP_PAD_1(p, f) f(p##1)
#define DECOMP_PAD_3(p, f) DECOMP_PAD_2(p, f) f(p##2)
#define DECOMP_PAD_4(p, f) DECOMP_PAD_3(p, f) f(p##3)
#define DECOMP_PAD_5(p, f) DECOMP_PAD_4(p, f) f(p##4)
#define DECOMP_PAD_6(p, f) DECOMP_PAD_5(p, f) f(p##5)
#define DECOMP_PAD_7(p, f) DECOMP_PAD_6(p, f) f(p##6)
#define DECOMP_PAD_8(p, f) DECOMP_PAD_7(p, f) f(p##7)
#define DECOMP_PAD_9(p, f) DECOMP_PAD_8(p, f) f(p##8)
#define DECOMP_PAD_10(p) DECOMP_PAD_NAME(p##0) DECOMP_PAD_NAME(p##1) DECOMP_PAD_NAME(p##2) DECOMP_PAD_NAME(p##3) DECOMP_PAD_NAME(p##4) DECOMP_PAD_NAME(p##5) DECOMP_PAD_NAME(p##6) DECOMP_PAD_NAME(p##7) DECOMP_PAD_NAME(p##8) DECOMP_PAD_NAME(p##9)
#define DECOMP_PAD_100(p) DECOMP_PAD_10(p##0) DECOMP_PAD_10(p##1) DECOMP_PAD_10(p##2) DECOMP_PAD_10(p##3) DECOMP_PAD_10(p##4) DECOMP_PAD_10(p##5) DECOMP_PAD_10(p##6) DECOMP_PAD_10(p##7) DECOMP_PAD_10(p##8) DECOMP_PAD_10(p##9)
#define DECOMP_PAD(id, a, b, c) DECOMP_PAD_##a(Pad##id##A, DECOMP_PAD_100) DECOMP_PAD_##b(Pad##id##B, DECOMP_PAD_10) DECOMP_PAD_##c(Pad##id##C, DECOMP_PAD_NAME)
#define DECOMP_PAD_C0(f)
#define DECOMP_PAD_C1(f) f;
#define DECOMP_PAD_C2(f) DECOMP_PAD_C1(f) f;
#define DECOMP_PAD_C3(f) DECOMP_PAD_C2(f) f;
#define DECOMP_PAD_C4(f) DECOMP_PAD_C3(f) f;
#define DECOMP_PAD_C5(f) DECOMP_PAD_C4(f) f;
#define DECOMP_PAD_C6(f) DECOMP_PAD_C5(f) f;
#define DECOMP_PAD_C7(f) DECOMP_PAD_C6(f) f;
#define DECOMP_PAD_C8(f) DECOMP_PAD_C7(f) f;
#define DECOMP_PAD_C9(f) DECOMP_PAD_C8(f) f;
#define DECOMP_PAD_T0(f)
#define DECOMP_PAD_T1(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T2(f) DECOMP_PAD_T1(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T3(f) DECOMP_PAD_T2(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T4(f) DECOMP_PAD_T3(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T5(f) DECOMP_PAD_T4(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T6(f) DECOMP_PAD_T5(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T7(f) DECOMP_PAD_T6(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T8(f) DECOMP_PAD_T7(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_T9(f) DECOMP_PAD_T8(f) DECOMP_PAD_C9(f) f;
#define DECOMP_PAD_CALLS(id, a, b) inline void PadCall##id() {} void PadCalls##id() { DECOMP_PAD_T##a(PadCall##id()) DECOMP_PAD_C##b(PadCall##id()) }
#define DECOMP_PAD_CALLER(id) inline void PadCall##id() {} inline void PadNine##id() { DECOMP_PAD_C9(PadCall##id()) }
#define DECOMP_PAD_MORE_CALLS(id, caller, a, b, c, d) void PadCalls##id() { DECOMP_PAD_T##a(PadNine##caller()) DECOMP_PAD_C##b(PadNine##caller()) DECOMP_PAD_T##c(PadCall##caller()) DECOMP_PAD_C##d(PadCall##caller()) }
#define DECOMP_PAD_INLINE(id, a, b, call) inline void PadInline##id() { DECOMP_PAD_T##a(call) DECOMP_PAD_C##b(call) }
#define DECOMP_PAD_EMIT(id, x, y, z) void PadEmit##id(void (**p)()) { p[0] = PadInline##x; p[1] = PadInline##y; p[2] = PadInline##z; }
// clang-format on

#ifdef MXDIRECTX_FOR_CONFIG
// CONFIG.EXE shares two files with LEGO1.DLL, but not their filler. This #include counts as one name there, and the
// compiler's choices repeat after 34.
DECOMP_PAD(config, 0, 3, 3)
#undef DECOMP_PAD
#undef DECOMP_PAD_CALLS
#define DECOMP_PAD(id, a, b, c)
#define DECOMP_PAD_CALLS(id, a, b)
#endif

#endif // DECOMP_PAD_H
