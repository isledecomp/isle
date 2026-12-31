#ifndef MXGEOMETRY3D_INL_H
#define MXGEOMETRY3D_INL_H

#include "mxgeometry3d.h"

// Apart from the class: retail has this function behind those of legowegedge.h, which needs the class itself.

// FUNCTION: LEGO1 0x10048ed0
// FUNCTION: BETA10 0x10011600
inline Mx3DPointFloat::Mx3DPointFloat(const Vector3& p_other) : Vector3(m_elements)
{
	EqualsImpl(p_other.m_data);
}

#endif // MXGEOMETRY3D_INL_H
