#ifndef RACESTANDSENTITY_H
#define RACESTANDSENTITY_H

#include "buildingentity.h"

class LegoEventNotificationParam;

// VTABLE: LEGO1 0x100d48a8
// VTABLE: BETA10 0x101bd818
// SIZE 0x68
class RaceStandsEntity : public BuildingEntity {
	// FUNCTION: LEGO1 0x1000efa0
	// FUNCTION: BETA10 0x100a9820
	const char* ClassName() const override // vtable+0x0c
	{
		// at LEGO1 0x100f0300, needs no annotation
		return "RaceStandsEntity";
	}

	// FUNCTION: LEGO1 0x1000efb0
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, RaceStandsEntity::ClassName()) || BuildingEntity::IsA(p_name);
	}

	MxLong HandleClick(LegoEventNotificationParam& p_param) override;

	// SYNTHETIC: LEGO1 0x1000f9e0
	// RaceStandsEntity::`scalar deleting destructor'
};

#endif // RACESTANDSENTITY_H
