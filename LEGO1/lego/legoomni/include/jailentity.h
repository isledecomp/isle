#ifndef JAILENTITY_H
#define JAILENTITY_H

#include "buildingentity.h"

class LegoEventNotificationParam;

// VTABLE: LEGO1 0x100d5200
// VTABLE: BETA10 0x101bd8e8
// SIZE 0x68
class JailEntity : public BuildingEntity {
	// FUNCTION: LEGO1 0x1000f0c0
	// FUNCTION: BETA10 0x100a9a80
	const char* ClassName() const override // vtable+0x0c
	{
		// at LEGO1 0x100f0300, needs no annotation
		return "RaceStandsEntity";
	}

	// FUNCTION: LEGO1 0x1000f0d0
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, JailEntity::ClassName()) || BuildingEntity::IsA(p_name);
	}

	MxLong HandleClick(LegoEventNotificationParam& p_param) override;

	// SYNTHETIC: LEGO1 0x1000fac0
	// JailEntity::`scalar deleting destructor'
};

#endif // JAILENTITY_H
