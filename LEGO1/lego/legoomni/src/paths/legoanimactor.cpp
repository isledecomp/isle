#include "decomp_pad.h"
DECOMP_PAD(LegoanimactorFront, 0, 0, 4)

#include "legoanimactor.h"

#include "anim/legoanim.h"
#include "define.h"
#include "legoanimpresenter.h"
#include "legopathboundary.h"
#include "legoworld.h"
#include "misc.h"
#include "mxutilities.h"

#include <assert.h>

DECOMP_PAD(Legoanimactor, 0, 0, 1)

DECOMP_SIZE_ASSERT(LegoAnimActor, 0x174)
DECOMP_SIZE_ASSERT(LegoAnimActorStruct, 0x20)

// SIZE 0x0c
class LegoDistanceKey : public LegoAnimKey {
public:
	// FUNCTION: BETA10 0x1003f1c0
	float GetDistance() { return m_distance; }

protected:
	float m_distance; // 0x08
};

DECOMP_PAD(LegoanimactorLegoAnimActorStruct, 0, 0, 1)

// FUNCTION: LEGO1 0x1001bf80
// FUNCTION: BETA10 0x1003dc10
LegoAnimActorStruct::LegoAnimActorStruct(
	float p_worldSpeed,
	LegoAnim* p_AnimTreePtr,
	LegoROI** p_roiMap,
	MxU32 p_numROIs
)
{
	m_worldSpeed = p_worldSpeed;
	m_AnimTreePtr = p_AnimTreePtr;
	m_roiMap = p_roiMap;
	m_numROIs = p_numROIs;
}

DECOMP_PAD_CALLS(LegoanimactorDestroyLegoAnimActorStruct, 1, 4)

// FUNCTION: LEGO1 0x1001c0a0
// FUNCTION: BETA10 0x1003dca1
LegoAnimActorStruct::~LegoAnimActorStruct()
{
	for (MxU16 i = 0; i < m_distanceKeys.size(); i++) {
		delete m_distanceKeys[i];
	}
}

// FUNCTION: BETA10 0x1003dd5e
float LegoAnimActorStruct::GetDistance(float p_time)
{
	if (m_distanceKeys.size() == 0) {
		return 0.0f;
	}

	if (((LegoDistanceKey*) m_distanceKeys[m_distanceKeys.size() - 1])->GetTime() <= p_time) {
		return ((LegoDistanceKey*) m_distanceKeys[m_distanceKeys.size() - 1])->GetDistance();
	}

	if (((LegoDistanceKey*) m_distanceKeys[0])->GetTime() >= p_time) {
		return 0.0f;
	}

	for (MxU32 i = 0; i < m_distanceKeys.size(); i++) {
		if (((LegoDistanceKey*) m_distanceKeys[i])->GetTime() < p_time) {
			continue;
		}
		else {
			float f = (p_time - ((LegoDistanceKey*) m_distanceKeys[i - 1])->GetTime()) /
					  (((LegoDistanceKey*) m_distanceKeys[i])->GetTime() -
					   ((LegoDistanceKey*) m_distanceKeys[i - 1])->GetTime());
			return ((LegoDistanceKey*) m_distanceKeys[i - 1])->GetDistance() +
				   (((LegoDistanceKey*) m_distanceKeys[i])->GetDistance() -
					((LegoDistanceKey*) m_distanceKeys[i - 1])->GetDistance()) *
					   f;
		}
	}

	assert(0);
	return -1.0f;
}

// FUNCTION: LEGO1 0x1001c130
// FUNCTION: BETA10 0x1003df3a
float LegoAnimActorStruct::GetDuration()
{
	assert(m_AnimTreePtr);
	return m_AnimTreePtr->GetDuration();
}

// FUNCTION: BETA10 0x1003df8c
float LegoAnimActorStruct::GetTotalDistance()
{
	if (m_distanceKeys.size() == 0) {
		return 0.0f;
	}
	else {
		return ((LegoDistanceKey*) m_distanceKeys[m_distanceKeys.size() - 1])->GetDistance();
	}
}

DECOMP_PAD(LegoanimactorDestroyLegoAnimActor, 0, 0, 7)

// FUNCTION: LEGO1 0x1001c140
// FUNCTION: BETA10 0x1003dfe4
LegoAnimActor::~LegoAnimActor()
{
	for (MxS32 i = 0; i < m_animMaps.size(); i++) {
		delete m_animMaps[i];
	}
}

// FUNCTION: LEGO1 0x1001c1f0
// FUNCTION: BETA10 0x1003f240
MxResult LegoAnimActor::GetTimeInCycle(float& p_timeInCycle)
{
	float duration = (float) m_animMaps[m_curAnim]->m_AnimTreePtr->GetDuration();
	p_timeInCycle = m_actorTime - duration * ((MxS32) (m_actorTime / duration));
	return SUCCESS;
}

// FUNCTION: LEGO1 0x1001c240
// FUNCTION: BETA10 0x1003e0db
void LegoAnimActor::ApplyTransform(Matrix4& p_transform)
{
	float timeInCycle;
	LegoPathActor::ApplyTransform(p_transform);

	if (m_curAnim >= 0) {
		GetTimeInCycle(timeInCycle);
		AnimateWithTransform(timeInCycle, p_transform);
	}
}

// FUNCTION: LEGO1 0x1001c290
// FUNCTION: BETA10 0x1003e144
void LegoAnimActor::Animate(float p_time)
{
	assert(m_roi);

	if (m_transformTime == 0) {
		m_transformTime = p_time - 1.0f;
	}

	if (m_actorState == c_initial && !m_userNavFlag && m_worldSpeed <= 0) {
		if (m_curAnim >= 0) {
			MxMatrix transform(m_local2World);
			float timeInCycle;
			GetTimeInCycle(timeInCycle);
			AnimateWithTransform(timeInCycle, transform);
		}

		m_transformTime = m_actorTime = p_time;
		return;
	}
	else {
		LegoPathActor::Animate(p_time);
	}
}

// FUNCTION: LEGO1 0x1001c360
// FUNCTION: BETA10 0x1003e2d3
MxResult LegoAnimActor::AnimateWithTransform(float p_time, Matrix4& p_transform)
{
	if (p_time >= 0) {
		assert((m_curAnim >= 0) && (m_curAnim < m_animMaps.size()));

		LegoROI** roiMap = m_animMaps[m_curAnim]->m_roiMap;
		MxU32 numROIs = m_animMaps[m_curAnim]->m_numROIs;

		if (m_boundary->GetVisibility()) {
			// name verified by BETA10 0x1003e407
			LegoTreeNode* n = m_animMaps[m_curAnim]->m_AnimTreePtr->GetRoot();

			assert(roiMap && n && m_roi && m_boundary);

			m_roi->SetVisibility(TRUE);

			for (MxS32 i = 0; i < numROIs; i++) {
				LegoROI* roi = roiMap[i];

				if (roi != NULL && m_roi != roi) {
					roi->SetVisibility(TRUE);
				}
			}

			for (i = 0; i < n->GetNumChildren(); i++) {
				LegoROI::ApplyAnimationTransformation(n->GetChild(i), p_transform, p_time, roiMap);
			}

			if (m_cameraFlag) {
				TransformPointOfView();
			}
		}
		else {
			MxU32 i;
			m_roi->SetVisibility(FALSE);

			for (i = 0; i < numROIs; i++) {
				LegoROI* roi = roiMap[i];

				if (roi != NULL && m_roi != roi) {
					roi->SetVisibility(FALSE);
				}
			}
		}

		return SUCCESS;
	}

	return FAILURE;
}

// FUNCTION: LEGO1 0x1001c450
// FUNCTION: BETA10 0x1003e590
MxResult LegoAnimActor::CreateAnimActorStruct(
	LegoAnim* p_AnimTreePtr,
	float p_worldSpeed,
	LegoROI** p_roiMap,
	MxU32 p_numROIs
)
{
	// the capitalization of `p_AnimTreePtr` was taken from BETA10
	assert(p_AnimTreePtr && p_roiMap);

	LegoAnimActorStruct* laas = new LegoAnimActorStruct(p_worldSpeed, p_AnimTreePtr, p_roiMap, p_numROIs);
	MxS32 i = 0; // counts along in BETA10, but nothing reads it

	for (vector<LegoAnimActorStruct*>::iterator it = m_animMaps.begin(); it != m_animMaps.end(); it++, i++) {
		if (p_worldSpeed < (*it)->m_worldSpeed) {
			m_animMaps.insert(it, laas);
			SetWorldSpeed(m_worldSpeed);
			return SUCCESS;
		}
	}

	m_animMaps.push_back(laas);
	SetWorldSpeed(m_worldSpeed);
	return SUCCESS;
}

DECOMP_PAD(LegoanimactorClearMaps, 1, 1, 6)
DECOMP_PAD_CALLS(LegoanimactorClearMaps, 2, 9)

// FUNCTION: LEGO1 0x1001c800
// FUNCTION: BETA10 0x1003e747
void LegoAnimActor::ClearMaps()
{
	for (MxU32 i = 0; i < m_animMaps.size(); i++) {
		delete m_animMaps[i];
	}

	m_animMaps.erase(m_animMaps.begin(), m_animMaps.end());
	m_curAnim = -1;
}

// FUNCTION: LEGO1 0x1001c870
// FUNCTION: BETA10 0x1003e7e4
void LegoAnimActor::SetWorldSpeed(MxFloat p_worldSpeed)
{
	if (p_worldSpeed < 0) {
		m_worldSpeed = 0;
	}
	else {
		m_worldSpeed = p_worldSpeed;
	}

	if (m_animMaps.size() > 0) {
		m_curAnim = 0;

		if (m_worldSpeed >= m_animMaps[m_animMaps.size() - 1]->m_worldSpeed) {
			m_curAnim = m_animMaps.size() - 1;
		}
		else {
			for (MxU32 i = 0; i < m_animMaps.size(); i++) {
				if (m_worldSpeed <= m_animMaps[i]->m_worldSpeed) {
					m_curAnim = i;
					break;
				}
			}
		}
	}
}

// FUNCTION: LEGO1 0x1001c920
// FUNCTION: BETA10 0x1003e914
void LegoAnimActor::ParseAction(char* p_extra)
{
	LegoPathActor::ParseAction(p_extra);

	LegoWorld* world = CurrentWorld();
	char value[256];

	if (world) {
		if (KeyValueStringParse(value, g_strANIMATION, p_extra)) {
			// name verified by BETA10 0x1003ea46
			for (char* token = strtok(value, g_parseExtraTokens); token; token = strtok(NULL, g_parseExtraTokens)) {
				// name verified by BETA10 0x1003e9f5
				LegoLocomotionAnimPresenter* p = (LegoLocomotionAnimPresenter*) world->Find("LegoAnimPresenter", token);

				assert(p);

				if (p != NULL) {
					token = strtok(NULL, g_parseExtraTokens);
					assert(token);

					if (token) {
						p->CreateROIAndBuildMap(this, atof(token));
					}
				}
			}
		}
	}
}

DECOMP_PAD(LegoanimactorEnd, 0, 4, 2)
