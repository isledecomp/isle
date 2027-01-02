#ifndef GASSTATIONENTITY_H
#define GASSTATIONENTITY_H

#include "buildingentity.h"

class LegoEventNotificationParam;

// VTABLE: LEGO1 0x100d5258
// VTABLE: BETA10 0x101bd6e0
// SIZE 0x68
class GasStationEntity : public BuildingEntity {
public:
	// FUNCTION: LEGO1 0x1000eb20
	// FUNCTION: BETA10 0x100a9490
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x100f0348
		return "GasStationEntity";
	}

	// FUNCTION: LEGO1 0x1000eb30
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, GasStationEntity::ClassName()) || BuildingEntity::IsA(p_name);
	}

	MxLong HandleClick(LegoEventNotificationParam& p_param) override;

	// SYNTHETIC: LEGO1 0x1000f890
	// GasStationEntity::`scalar deleting destructor'
};

#endif // GASSTATIONENTITY_H
