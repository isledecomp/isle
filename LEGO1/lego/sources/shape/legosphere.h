#ifndef __LEGOSPHERE_H
#define __LEGOSPHERE_H

#include "legovertex.h"

// SIZE 0x10
class LegoSphere {
public:
	// FUNCTION: BETA10 0x1018cc30
	LegoSphere() { m_radius = 0.0F; }

	// FUNCTION: BETA10 0x1018cc60
	LegoVertex& GetCenter() { return m_center; }

	void SetCenter(LegoVertex& p_center) { m_center = p_center; }

	// FUNCTION: BETA10 0x1018cc80
	LegoFloat GetRadius() { return m_radius; }

	void SetRadius(LegoFloat p_radius) { m_radius = p_radius; }
	LegoResult Read(LegoStorage* p_storage);

protected:
	LegoVertex m_center; // 0x00
	LegoFloat m_radius;  // 0x0c
};

#endif // __LEGOSPHERE_H
