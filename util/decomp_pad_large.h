#ifndef DECOMP_PAD_LARGE_H
#define DECOMP_PAD_LARGE_H

#include "decomp_pad.h"

// DECOMP_PAD_LARGE(id, t, a, b, c) declares tabc names, for the few files that need more than DECOMP_PAD can declare.
// It has its own header because every #include and #define in decomp_pad.h counts for all the files that use it.

// clang-format off
#define DECOMP_PAD_1000(p) DECOMP_PAD_100(p##0) DECOMP_PAD_100(p##1) DECOMP_PAD_100(p##2) DECOMP_PAD_100(p##3) DECOMP_PAD_100(p##4) DECOMP_PAD_100(p##5) DECOMP_PAD_100(p##6) DECOMP_PAD_100(p##7) DECOMP_PAD_100(p##8) DECOMP_PAD_100(p##9)
#define DECOMP_PAD_LARGE(id, t, a, b, c) DECOMP_PAD_##t(Pad##id##T, DECOMP_PAD_1000) DECOMP_PAD(id, a, b, c)
// clang-format on

#endif // DECOMP_PAD_LARGE_H
