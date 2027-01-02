#ifndef CAVEENTITY_H
#define CAVEENTITY_H

#include "buildingentity.h"

class LegoEventNotificationParam;

// VTABLE: LEGO1 0x100d50c0
// VTABLE: BETA10 0x101bd880
// SIZE 0x68
class CaveEntity : public BuildingEntity {
	// FUNCTION: LEGO1 0x1000f1e0
	// FUNCTION: BETA10 0x100a9950
	const char* ClassName() const override // vtable+0x0c
	{
		// at LEGO1 0x100f0300, needs no annotation
		return "RaceStandsEntity";
	}

	// FUNCTION: LEGO1 0x1000f1f0
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, CaveEntity::ClassName()) || BuildingEntity::IsA(p_name);
	}

	MxLong HandleClick(LegoEventNotificationParam& p_param) override;

	// SYNTHETIC: LEGO1 0x1000fa50
	// CaveEntity::`scalar deleting destructor'
};

#endif // CAVEENTITY_H
