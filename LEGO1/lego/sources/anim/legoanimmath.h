#ifndef LEGOANIMMATH_H
#define LEGOANIMMATH_H

#include "decomp_pad.h"

// VC++ 4.2 writes constants in the order of the functions that use them. In legoanim.cpp the inline functions of
// Vector4 and Matrix4 stand behind those of MxQuaternionTransformer.
DECOMP_PAD(LegoanimQuaternion, 0, 1, 7)

#undef VECTOR4D_H
#include "realtime/vector4d.inl.h"
#undef MATRIX4D_H
#include "realtime/matrix4d.inl.h"

#endif // LEGOANIMMATH_H
