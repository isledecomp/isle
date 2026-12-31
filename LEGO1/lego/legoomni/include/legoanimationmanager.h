#ifndef LEGOANIMATIONMANAGER_H
#define LEGOANIMATIONMANAGER_H

#include "decomp.h"
#include "legolocations.h"
#include "legomain.h"
#include "legostate.h"
#include "legotraninfolist.h"
#include "mxcore.h"
#include "mxgeometry/mxquaternion.h"
#include "mxgeometry/mxgeometry4d.inl.h"

class LegoAnimPresenter;
class LegoEntity;
class LegoExtraActor;
class LegoFile;
class LegoPathActor;
class LegoPathBoundary;
class LegoROIList;
struct LegoOrientedEdge;
class LegoWorld;
class MxDSAction;

// SIZE 0x30
struct ModelInfo {
	char* modelName;      // 0x00
	MxU8 m_unk0x04;       // 0x04
	float m_location[3];  // 0x08
	float m_direction[3]; // 0x14
	float m_up[3];        // 0x20
	MxU8 m_isVehicle;     // 0x2c
};

// SIZE 0x30
struct AnimInfo {
	char* animName;        // 0x00
	MxU32 m_objectId;      // 0x04
	MxS16 m_location;      // 0x08
	MxBool m_hasUserActor; // 0x0a
	MxU8 m_unk0x0b;        // 0x0b
	MxU8 m_actorMask;      // 0x0c
	MxU8 m_unk0x0d;        // 0x0d
	float m_bounds[4];     // 0x10
	MxU8 m_modelCount;     // 0x20
	MxU16 m_playCount;     // 0x22
	ModelInfo* models;     // 0x24
	MxS8 m_characterIndex; // 0x28
	MxBool m_enabled;      // 0x29
	MxS8 m_vehicleIds[3];  // 0x2a
};

// VTABLE: LEGO1 0x100d8d80
// VTABLE: BETA10 0x101bae58
// SIZE 0x1c
class AnimState : public LegoState {
public:
	AnimState();
	~AnimState() override; // vtable+0x00

	// FUNCTION: LEGO1 0x10065070
	// FUNCTION: BETA10 0x1004afe0
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x100f0460
		return "AnimState";
	}

	// FUNCTION: LEGO1 0x10065080
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, AnimState::ClassName()) || LegoState::IsA(p_name);
	}

	MxBool Reset() override;                             // vtable+0x18
	MxResult Serialize(LegoStorage* p_storage) override; // vtable+0x1c

	void CopyToAnims(MxU32 p_numAnims, AnimInfo* p_anims, MxU32& p_outExtraCharacterId);
	void InitFromAnims(MxU32 p_numAnims, AnimInfo* p_anims, MxU32 p_extraCharacterId);

	// SYNTHETIC: LEGO1 0x10065130
	// AnimState::`scalar deleting destructor'

private:
	MxU32 m_extraCharacterId; // 0x08

	// appears to store the length of m_animSaveInfo
	MxU32 m_numAnims; // 0x0c
	// dynamically sized array of MxU16, corresponding to AnimInfo::m_playCount
	MxU16* m_animSaveInfo; // 0x10

	MxU32 m_numCams; // 0x14
	// dynamically sized array of bools, corresponding to LegoLocation.m_unk0x5c
	MxBool* m_camAnimFired; // 0x18
};

// VTABLE: LEGO1 0x100d8c18
// VTABLE: BETA10 0x101bab60
// SIZE 0x500
class LegoAnimationManager : public MxCore {
public:
	// SIZE 0x18
	struct Character {
		const char* m_name;        // 0x00
		MxBool m_inExtras;         // 0x04
		MxS8 m_vehicleId;          // 0x05
		undefined m_unk0x06;       // 0x06 (unused?)
		MxBool m_available;        // 0x07
		MxBool m_enabled;          // 0x08
		MxBool m_canBeExtra;       // 0x09
		MxS32 m_speedUpdateDelay;  // 0x0c
		MxS32 m_unk0x10;           // 0x10
		MxBool m_active;           // 0x14
		MxU8 m_vehicleProbability; // 0x15
		MxS8 m_cycleIndex;         // 0x16
	};

	// SIZE 0x08
	struct Vehicle {
		const char* m_name; // 0x00
		MxBool m_available; // 0x04
		MxBool m_inUse;     // 0x05
	};

	// SIZE 0x18
	struct Extra {
		LegoROI* roi;        // 0x00
		MxS32 m_characterId; // 0x04
		MxLong m_spawnTime;  // 0x08
		MxBool m_active;     // 0x0c
		MxBool m_unk0x0d;    // 0x0d
		float m_speed;       // 0x10
		MxBool m_hasVehicle; // 0x14
	};

	enum PlayMode {
		e_fromAnimation = 0,
		e_userActor,
		e_noUserActor
	};

	LegoAnimationManager();
	~LegoAnimationManager() override;

	MxLong Notify(MxParam& p_param) override; // vtable+0x04
	MxResult Tickle() override;               // vtable+0x08

	// FUNCTION: LEGO1 0x1005ec80
	// FUNCTION: BETA10 0x100483d0
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x100f7508
		return "LegoAnimationManager";
	}

	// FUNCTION: LEGO1 0x1005ec90
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, ClassName()) || MxCore::IsA(p_name);
	}

	void Reset(MxBool p_und);
	void Suspend();
	void Resume();
	void SetExtrasEnabled(MxBool p_enable);
	void EnableCamAnims(MxBool p_enableCamAnims);
	MxResult LoadWorldInfo(LegoOmni::World p_worldId);
	MxBool FindVehicle(const char* p_name, MxU32& p_index);
	MxResult ReadAnimInfo(LegoStorage* p_storage, AnimInfo* p_info);
	MxResult ReadModelInfo(LegoStorage* p_storage, ModelInfo* p_info);
	void EnableCharacters(const LegoChar* p_characterNames[], MxU32 p_numCharacterNames);
	void EnableAllCharacters(MxBool p_enabled);
	void EnableAnimations(MxS32 p_objectIds[], MxU32 p_numObjectIds);
	void EnableAllAnimations(MxBool p_enabled);
	void SetAnimSequenceActive(MxBool p_active);
	MxResult StartEntityAction(MxDSAction& p_dsAction, LegoEntity* p_entity);
	MxResult StartAnimationForObject(
		MxU32 p_objectId,
		MxMatrix* p_matrix,
		MxBool p_param3,
		MxU8 p_param4,
		LegoROI* p_roi,
		MxBool p_param6,
		MxBool p_param7,
		MxBool p_param8,
		MxBool p_param9
	);
	void CameraTriggerFire(LegoPathActor* p_actor, MxBool, MxU32 p_location, MxBool p_bool);
	void StopAnimations(MxBool p_und);
	LegoTranInfo* GetTranInfo(MxU32 p_index);
	void LoadTransitionSounds();
	void PurgeExtra(MxBool p_und);
	void MarkExtraForRemoval(LegoExtraActor* p_actor);
	void AddExtra(MxS32 p_location, MxBool p_und);
	void ProcessExtraROIs(LegoROIList* p_list, LegoAnimPresenter* p_presenter);
	void CollectActorROIs(LegoROIList* p_list);
	MxResult SpawnBrickster(Vector3* p_position);
	MxResult SpawnMamaPapa(Vector3* p_position);
	MxResult SetCharacterTimeout(const char* p_name, MxS32 p_speedUpdateDelay, MxS32 p_unk0x10);
	MxBool IsAnimationDone(MxU32 p_objectId);

	static void configureLegoAnimationManager(MxS32 p_legoAnimationManagerConfig);

	// SYNTHETIC: LEGO1 0x1005ed10
	// LegoAnimationManager::`scalar deleting destructor'

private:
	void Init();
	MxResult StartAnimation(
		MxU32 p_index,
		MxBool p_hasUserActor,
		MxMatrix* p_matrix,
		MxBool p_bool1,
		LegoROI* p_roi,
		MxBool p_bool2,
		MxBool p_bool3,
		MxBool p_bool4,
		MxBool p_bool5
	);
	MxResult StartActionByObjectId(MxU32 p_objectId, MxMatrix* p_matrix, MxBool p_und1, MxBool p_und2);
	void DeleteAnimations();
	void FlushTransitionInfos();
	MxResult GetAnimationRange(MxS32 p_location, MxU16& p_animRangeStart, MxU16& p_animRangeEnd);
	MxU16 FindBestAnimation(
		LegoROI* p_roi,
		Vector3& p_direction,
		Vector3& p_position,
		LegoPathBoundary* p_boundary,
		float p_speed,
		MxU8 p_actorMask,
		MxBool p_hasVehicle
	);
	MxS8 GetCharacterIndex(const char* p_name);
	MxBool HasOverlappingActor(AnimInfo& p_info);
	MxBool ModelExists(AnimInfo& p_info, const char* p_name);
	void ReleaseModels(AnimInfo& p_info);
	MxBool IsROIInRange(Mx3DPointFloat& p_position, float p_und, LegoROI* p_roi);
	MxBool IsAnimationUnavailable(AnimInfo& p_info);
	MxBool SpawnExtraActor(LegoROI* p_roi, LegoAnimPresenter* p_presenter);
	void ReleaseActorROI(LegoROI* p_roi);
	void ReleaseAllActorROIs();
	MxBool CreateExtraActorAnimation(LegoWorld* p_world, LegoExtraActor* p_actor, MxU8 p_mood, MxU32 p_characterId);
	void UpdateExtras();
	void ReleaseUnusedActorROIs(LegoAnimPresenter* p_presenter);
	MxBool IsLocationOutsideView(LegoLocation::Boundary& p_hl, LegoWorld* p_world);
	MxBool IsEdgePointOutsideView(LegoPathBoundary* p_boundary, LegoOrientedEdge* p_edge, float p_destScale);
	MxBool FindHiddenEdgePair(LegoLocation::Boundary* p_boundary, MxBool p_bool1, MxBool p_bool2);
	MxResult PlaceExtraActor(
		const char* p_name,
		const char* p_boundaryName,
		MxS32 p_src,
		float p_srcScale,
		MxS32 p_dest,
		float p_destScale,
		MxU32 p_undIdx1,
		MxS32 p_speedUpdateDelay,
		MxU32 p_undIdx2,
		MxS32 p_unk0x10,
		float p_speed
	);
	void StartCameraTransition(LegoTranInfo* p_tranInfo, MxLong p_time);
	void UpdateCameraTransition(MxLong p_time);

	LegoOmni::World m_worldId;                      // 0x08
	MxU16 m_animCount;                              // 0x0c
	MxU16 m_animRangeStart;                         // 0x0e
	MxU16 m_animRangeEnd;                           // 0x10
	AnimInfo* m_anims;                              // 0x14
	undefined2 m_animIndex;                         // 0x18
	MxBool m_animSequenceActive;                    // 0x1a
	MxU32 m_indexCounter;                           // 0x1c
	LegoTranInfoList* m_tranInfoList;               // 0x20
	LegoTranInfoList* m_tranInfoList2;              // 0x24
	MxPresenter* m_soundPresenters[2];              // 0x28
	MxLong m_soundDelays[2];                        // 0x30
	MxBool m_soundsReady;                           // 0x38
	MxBool m_animRunning;                           // 0x39
	MxBool m_enableCamAnims;                        // 0x3a
	Extra m_extras[40];                             // 0x3c
	MxU32 m_lastExtraCharacterId;                   // 0x3fc
	MxBool m_extrasEnabled;                         // 0x400
	MxBool m_unk0x401;                              // 0x401
	MxBool m_animationsActive;                      // 0x402
	MxLong m_lastAnimTime;                          // 0x404
	MxLong m_lastExtraSpawnTime;                    // 0x408
	MxLong m_lastExtraUpdateTime;                   // 0x40c
	MxLong m_extraSpawnInterval;                    // 0x410
	MxU32 m_extraCount;                             // 0x414
	MxU32 m_numAllowedExtras;                       // 0x418
	MxU32 m_maxAllowedExtras;                       // 0x41c
	AnimState* m_animState;                         // 0x420
	LegoROIList* m_roiList;                         // 0x424
	MxBool m_suspendedEnableCamAnims;               // 0x428
	MxBool m_suspendedExtrasEnabled;                // 0x429
	MxBool m_suspendedAnimationsActive;             // 0x42a
	MxBool m_suspended;                             // 0x42b
	LegoTranInfo* m_transitionInfo;                 // 0x42c
	MxBool m_transitionActive;                      // 0x430
	MxLong m_transitionStartTime;                   // 0x434
	MxLong m_transitionEndTime;                     // 0x438
	MxMatrix m_transitionStartMatrix;               // 0x43c
	MxMatrix m_transitionEndMatrix;                 // 0x484
	MxQuaternionTransformer m_transitionQuaternion; // 0x4cc
};

// TEMPLATE: LEGO1 0x10061750
// MxListCursor<LegoTranInfo *>::MxListCursor<LegoTranInfo *>

// TEMPLATE: BETA10 0x1004b5d0
// MxListCursor<LegoTranInfo *>::Next

#endif // LEGOANIMATIONMANAGER_H
