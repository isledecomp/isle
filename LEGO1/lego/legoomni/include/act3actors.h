#ifndef ACT3ACTORS_H
#define ACT3ACTORS_H

#include "legoanimactor.h"

// File name verified by multiple assertions, e.g. BETA10 0x10018391

class Act3Ammo;
struct LegoBuildingInfo;
struct LegoPlantInfo;
class LegoWorld;

// VTABLE: LEGO1 0x100d7920 LegoPathActor
// VTABLE: LEGO1 0x100d79f0 LegoAnimActor
// SIZE 0x1a8
class Act3Shark : public LegoAnimActor {
public:
	Act3Shark();

	void ParseAction(char*) override;    // vtable+0x20
	void Animate(float p_time) override; // vtable+0x70

	// LegoAnimActor vtable
	virtual MxResult EatPizza(Act3Ammo* p_ammo); // vtable+0x10

	// FUNCTION: LEGO1 0x100430d0
	const char* ClassName() const override // vtable+0x0c
	{
		// Does not exist in BETA10
		// STRING: LEGO1 0x100f03a0
		return "Act3Shark";
	}

	MxFloat GetEatStartTime() { return m_eatStartTime; }

	void SetEatStartTime(MxFloat p_eatStartTime) { m_eatStartTime = p_eatStartTime; }

	// SYNTHETIC: LEGO1 0x10043030
	// Act3Shark::`scalar deleting destructor'

private:
	list<Act3Ammo*> m_eatPizzas;    // 0x1c
	Act3Ammo* m_nextPizza;          // 0x28
	MxFloat m_eatStartTime;         // 0x2c
	LegoWorld* m_world;             // 0x30
	LegoAnimActorStruct* m_eatAnim; // 0x34
	LegoROI* m_unk0x38;             // 0x38
	Mx3DPointFloat m_pizzaPosition; // 0x3c
};

// VTABLE: LEGO1 0x100d7668 LegoPathActor
// VTABLE: LEGO1 0x100d7738 LegoAnimActor
// VTABLE: BETA10 0x101b8a98 LegoPathActor
// VTABLE: BETA10 0x101b8b88 LegoAnimActor
// SIZE 0x178
class Act3Actor : public LegoAnimActor {
public:
	Act3Actor();

	MxU32 StepState(float p_time, Matrix4& p_transform) override;      // vtable+0x90
	MxResult HitActor(LegoPathActor* p_actor, MxBool p_bool) override; // vtable+0x94

	// FUNCTION: LEGO1 0x100431b0
	// FUNCTION: BETA10 0x1001d320
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x100f03ac
		return "Act3Actor";
	}

	MxFloat GetHitAnimationEndTime() { return m_hitAnimationEndTime; }

	void SetHitAnimationEndTime(MxFloat p_hitAnimationEndTime) { m_hitAnimationEndTime = p_hitAnimationEndTime; }

	// SYNTHETIC: LEGO1 0x10043330
	// Act3Actor::`scalar deleting destructor'

	// SYNTHETIC: LEGO1 0x10040fa0
	// SYNTHETIC: BETA10 0x1001c8d0
	// Act3Actor::~Act3Actor

private:
	static Mx3DPointFloat g_positionOffset;

	MxFloat m_hitAnimationEndTime; // 0x1c
};

// VTABLE: LEGO1 0x100d7750 LegoPathActor
// VTABLE: LEGO1 0x100d7820 LegoAnimActor
// SIZE 0x188
class Act3Cop : public Act3Actor {
public:
	struct Act3CopDest {
		// name verified by BETA10 0x10018776
		const char* m_bName; // 0x00

		// name verified by BETA10 0x100187cb
		LegoPathBoundary* m_boundary; // 0x04

		MxFloat m_position[3];  // 0x08
		MxFloat m_direction[3]; // 0x14
	};

	Act3Cop();

	void ParseAction(char* p_extra) override;           // vtable+0x20
	void Animate(float p_time) override;                // vtable+0x70
	MxResult HitActor(LegoPathActor*, MxBool) override; // vtable+0x94
	MxResult CalculateSpline() override;                // vtable+0x9c

	MxFloat GetEatEndTime() { return m_eatEndTime; }

	void SetEatEndTime(MxFloat p_eatEndTime) { m_eatEndTime = p_eatEndTime; }

	MxResult HitByAmmo(Act3Ammo& p_ammo, const Vector3&);
	MxResult SelectNextDestination();

	// SYNTHETIC: LEGO1 0x10043120
	// Act3Cop::`scalar deleting destructor'

private:
	MxFloat m_eatEndTime; // 0x20
	LegoWorld* m_world;   // 0x24

	// name verified by BETA10 0x10018aa1
	LegoAnimActorStruct* m_eatAnim; // 0x28

	undefined4 m_unk0x2c; // 0x2c
};

// VTABLE: LEGO1 0x100d7838 LegoPathActor
// VTABLE: LEGO1 0x100d7908 LegoAnimActor
// SIZE 0x1b4
class Act3Brickster : public Act3Actor {
public:
	Act3Brickster();
	~Act3Brickster() override;

	void ParseAction(char* p_extra) override;                          // vtable+0x20
	void Animate(float p_time) override;                               // vtable+0x70
	MxResult HitActor(LegoPathActor* p_actor, MxBool p_bool) override; // vtable+0x94
	void SwitchBoundary(
		LegoPathBoundary*& p_boundary,
		LegoOrientedEdge*& p_edge,
		float& p_scale
	) override;                          // vtable+0x98
	MxResult CalculateSpline() override; // vtable+0x9c

	MxFloat GetEatEndTime() { return m_eatEndTime; }
	MxFloat GetStateEndTime() { return m_stateEndTime; }
	MxFloat GetShootEndTime() { return m_shootEndTime; }

	void SetEatEndTime(MxFloat p_eatEndTime) { m_eatEndTime = p_eatEndTime; }
	void SetStateEndTime(MxFloat p_stateEndTime) { m_stateEndTime = p_stateEndTime; }
	void SetShootEndTime(MxFloat p_shootEndTime) { m_shootEndTime = p_shootEndTime; }

	MxResult HitByAmmo(Act3Ammo& p_ammo, const Vector3&);
	MxResult SelectNextTarget();

	// SYNTHETIC: LEGO1 0x10043250
	// Act3Brickster::`scalar deleting destructor'

private:
	MxS32 CheckCopProximity();

	MxFloat m_eatEndTime;              // 0x20
	MxFloat m_stateEndTime;            // 0x24
	LegoWorld* m_world;                // 0x28
	LegoPlantInfo* m_pInfo;            // 0x2c
	LegoBuildingInfo* m_bInfo;         // 0x30
	LegoAnimActorStruct* m_shootAnim;  // 0x34
	undefined4 m_state;                // 0x38
	Mx3DPointFloat m_buildingPosition; // 0x3c
	MxFloat m_shootEndTime;            // 0x50
	MxFloat m_nextHitSoundTime;        // 0x54
	MxU8 m_pizzasEaten;                // 0x58
};

// FUNCTION: LEGO1 0x1003ff10
// FUNCTION: BETA10 0x1001c890
// Act3Actor::`vbase destructor'

// TEMPLATE: LEGO1 0x10042c20 SYMBOL
// ??1?$list@PAVAct3Ammo@@V?$allocator@PAVAct3Ammo@@@@@@QAE@XZ

// TEMPLATE: LEGO1 0x10042c90
// List<Act3Ammo *>::~List<Act3Ammo *>

// TEMPLATE: LEGO1 0x10042ee0 SYMBOL
// ?erase@?$list@PAVAct3Ammo@@V?$allocator@PAVAct3Ammo@@@@@@QAE?AViterator@1@V21@@Z

// GLOBAL: LEGO1 0x100d7660
// Act3Actor::`vbtable'

// GLOBAL: LEGO1 0x100d7748
// Act3Cop::`vbtable'

// GLOBAL: LEGO1 0x100d7830
// Act3Brickster::`vbtable'

// GLOBAL: LEGO1 0x100d7918
// Act3Shark::`vbtable'

#endif // ACT3ACTORS_H
