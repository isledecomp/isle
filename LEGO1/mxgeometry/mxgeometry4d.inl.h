#ifndef MXGEOMETRY4D_INL_H
#define MXGEOMETRY4D_INL_H

#include "mxgeometry4d.h"

// Apart from the class: retail has this function behind those of helicopter.h, which needs the class itself.

// FUNCTION: LEGO1 0x10003200
// FUNCTION: BETA10 0x10048da0
inline void Mx4DPointFloat::operator=(const Vector4& p_impl)
{
	EqualsImpl(p_impl.m_data);
}

#endif // MXGEOMETRY4D_INL_H
