#include "decomp_pad.h"
#undef PADAAG
DECOMP_PAD(Act3actorsFront, 0, 2, 8)

#include "act3actors.h"

#include "act3.h"
#include "act3ammo.h"
#include "anim/legoanim.h"
#include "define.h"
#include "legoanimpresenter.h"
#include "legobuildingmanager.h"
#include "legocachesoundmanager.h"
#include "legopathedgecontainer.h"
#include "legoplantmanager.h"
#include "legoplants.h"
#include "legosoundmanager.h"
#include "misc.h"
#include "mxdebug.h"
#include "mxmisc.h"
#include "mxtimer.h"
#include "mxutilities.h"
#include "roi/legoroi.h"

#include <assert.h>

DECOMP_PAD(Act3actors, 0, 6, 5)

DECOMP_SIZE_ASSERT(Act3Actor, 0x178)
DECOMP_SIZE_ASSERT(Act3Cop, 0x188)
DECOMP_SIZE_ASSERT(Act3Cop::Act3CopDest, 0x20)
DECOMP_SIZE_ASSERT(Act3Brickster, 0x1b4)
DECOMP_SIZE_ASSERT(Act3Shark, 0x1a8)

// name verified by BETA10 0x10018776
// GLOBAL: LEGO1 0x100f4120
// GLOBAL: BETA10 0x101dcdc8
Act3Cop::Act3CopDest g_copDest[5] = {
	{"INT38", NULL, {3.69, -1.31251, -59.231}, {-0.99601698, 0.0, -0.089166}},
	{
		"EDG02_08",
		NULL,
		{
			-96.459999,
			4.0,
			11.22,
		},
		{
			-0.9725,
			0.0,
			-0.23,
		},
	},
	{
		"INT18",
		NULL,
		{
			28.076799,
			2.0,
			32.11,
		},
		{
			-0.19769999,
			0.0,
			0.98,
		},
	},
	{
		"INT48",
		NULL,
		{
			84.736,
			9.0,
			-1.965,
		},
		{
			0.241,
			0.0,
			-0.97,
		},
	},
	{"INT42",
	 NULL,
	 {
		 63.76178,
		 0.999993,
		 -77.739998,
	 },
	 {
		 0.47999999,
		 0.0,
		 -0.87699997,
	 }}
};

// Initialized at LEGO1 0x1003fa20
// GLOBAL: LEGO1 0x10104ef0
Mx3DPointFloat Act3Actor::g_positionOffset = Mx3DPointFloat(0.0, 5.0, 0.0);

// FUNCTION: LEGO1 0x1003fa50
// FUNCTION: BETA10 0x10017fb8
Act3Actor::Act3Actor()
{
	m_hitAnimationEndTime = 0;
}

// FUNCTION: LEGO1 0x1003fb70
// FUNCTION: BETA10 0x100180ab
MxU32 Act3Actor::StepState(float p_time, Matrix4& p_transform)
{
	// GLOBAL: LEGO1 0x100d75e4
	static const float g_hitAnimationDelay = 2000.0f;

	// Note: Code duplication with LegoExtraActor::StepState
	switch (m_actorState & c_maxState) {
	case c_initial:
	case c_ready:
		return TRUE;
	case c_hit:
		m_hitAnimationEndTime = g_hitAnimationDelay + p_time;
		m_actorState = c_hitAnimation;
		m_actorTime += (p_time - m_transformTime) * m_worldSpeed;
		m_transformTime = p_time;
		return FALSE;
	case c_hitAnimation:
		assert(!m_userNavFlag);
		Vector3 positionRef(p_transform[3]);

		p_transform = m_roi->GetLocal2World();

		if (m_hitAnimationEndTime > p_time) {
			Mx3DPointFloat position;

			position = positionRef;
			positionRef.Clear();
			p_transform.RotateX(0.6);
			positionRef = position;

			m_actorTime += (p_time - m_transformTime) * m_worldSpeed;
			m_transformTime = p_time;

			ApplyTransform(p_transform);
			return FALSE;
		}
		else {
			m_actorState = c_initial;
			m_hitAnimationEndTime = 0;

			positionRef -= g_positionOffset;
			m_roi->SetLocal2World(p_transform);
			m_roi->WrappedUpdateWorldData();
			return TRUE;
		}
	}

	return FALSE;
}

DECOMP_PAD_CALLS(Act3actorsHitActor, 2, 7)

// FUNCTION: LEGO1 0x1003fd90
// FUNCTION: BETA10 0x10018328
MxResult Act3Actor::HitActor(LegoPathActor* p_actor, MxBool p_bool)
{
	if (!p_actor->GetUserNavFlag() && p_bool) {
		if (p_actor->GetActorState() != c_initial) {
			return FAILURE;
		}

		MxMatrix local2world;
		LegoROI* roi = p_actor->GetROI();
		assert(roi);

		local2world = roi->GetLocal2World();

		Vector3 position(local2world[3]);
		position += g_positionOffset;

		roi->SetLocal2World(local2world);
		roi->WrappedUpdateWorldData();

		p_actor->SetActorState(c_hit | c_noCollide);
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x1003fe30
// FUNCTION: BETA10 0x10018412
Act3Cop::Act3Cop()
{
	m_eatEndTime = -1.0f;
	m_world = NULL;
	SetActorState(c_disabled);
}

// FUNCTION: LEGO1 0x1003ff70
// FUNCTION: BETA10 0x10018526
MxResult Act3Cop::HitActor(LegoPathActor* p_actor, MxBool p_bool)
{
	LegoROI* roi = p_actor->GetROI();

	if (p_bool && !strncmp(roi->GetName(), "dammo", 5)) {
		MxS32 index = -1;
		if (sscanf(roi->GetName(), "dammo%d", &index) != 1) {
			assert(0);
		}

		assert(m_world);
		((Act3*) m_world)->EatDonut(index);
		m_eatEndTime = m_transformTime + 2000;
		SetWorldSpeed(6.0);

		assert(SoundManager()->GetCacheSoundManager());
		SoundManager()->GetCacheSoundManager()->Play("eatdn", NULL, FALSE);
		SelectNextDestination();
	}
	else {
		if (((Act3*) m_world)->m_brickster->GetROI() != roi) {
			if (p_bool) {
				return Act3Actor::HitActor(p_actor, p_bool);
			}
		}
		else {
			((Act3*) m_world)->GoodEnding(roi->GetLocal2World());
		}
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x10040060
// FUNCTION: BETA10 0x100186fa
void Act3Cop::ParseAction(char* p_extra)
{
	m_world = CurrentWorld();
	LegoAnimActor::ParseAction(p_extra);
	((Act3*) m_world)->AddCop(this);
	Act3* world = (Act3*) m_world;
	MxS32 i;

	// The typecast is necessary for correct signedness
	for (i = 0; i < (MxS32) sizeOfArray(g_copDest); i++) {
		assert(g_copDest[i].m_bName);
		g_copDest[i].m_boundary = world->FindPathBoundary(g_copDest[i].m_bName);
		assert(g_copDest[i].m_boundary);

		if (g_copDest[i].m_boundary) {
			Mx3DPointFloat point(g_copDest[i].m_position[0], g_copDest[i].m_position[1], g_copDest[i].m_position[2]);
			LegoPathBoundary* boundary = g_copDest[i].m_boundary;

			for (MxS32 j = 0; j < boundary->GetNumEdges(); j++) {
				Mx4DPointFloat* edgeNormal = boundary->GetEdgeNormal(j);
				if (point.Dot(*edgeNormal, point) + edgeNormal->index_operator(3) < -0.001) {
					MxTrace("Bad Act3 cop destination %d\n", i);
					break;
				}
			}

			Mx4DPointFloat* boundary0x14 = boundary->GetUp();

			if (point.Dot(point, *boundary0x14) + boundary0x14->index_operator(3) > 0.001 ||
				point.Dot(point, *boundary0x14) + boundary0x14->index_operator(3) < -0.001) {
				g_copDest[i].m_position[1] =
					-(boundary0x14->index_operator(3) + boundary0x14->index_operator(0) * point[0] +
					  boundary0x14->index_operator(2) * point[2]) /
					boundary0x14->index_operator(1);

				MxTrace(
					"Act3 cop destination %d (%g, %g, %g) is not on plane of boundary %s...adjusting to (%g, %g, %g)\n",
					i,
					point[0],
					point[1],
					point[2],
					boundary->GetName(),
					point[0],
					g_copDest[i].m_position[1],
					point[2]
				);
			}
		}
	}

	for (i = 0; i < m_animMaps.size(); i++) {
		if (m_animMaps[i]->GetWorldSpeed() == -1.0f) {
			m_eatAnim = m_animMaps[i];
		}
	}

#ifdef BETA10
	assert(m_eatAnim);
#endif
}

// FUNCTION: LEGO1 0x100401f0
// FUNCTION: BETA10 0x10018abf
void Act3Cop::Animate(float p_time)
{
	Act3Actor::Animate(p_time);

	if (m_eatEndTime > 0.0f && m_eatEndTime < m_transformTime) {
		SetWorldSpeed(2.0f);
		m_eatEndTime = -1.0f;
	}

	Act3Brickster* brickster = ((Act3*) m_world)->m_brickster;

	if (brickster != NULL && brickster->GetROI() != NULL && m_roi != NULL) {
		Mx3DPointFloat local34(brickster->GetROI()->GetLocal2World()[3]);
		local34 -= m_roi->GetLocal2World()[3];

		float distance = local34.LenSquared();

		if (distance < 4.0f) {
			((Act3*) m_world)->GoodEnding(brickster->GetROI()->GetLocal2World());
			return;
		}

		if (distance < 25.0f) {
			brickster->SetActorState(c_disabled);
			SelectNextDestination();
			return;
		}
	}

	if (m_grec == NULL) {
		SelectNextDestination();
	}
}

DECOMP_PAD(Act3actorsHitByAmmo, 0, 2, 0)

// FUNCTION: LEGO1 0x10040350
// FUNCTION: BETA10 0x10018c4a
MxResult Act3Cop::HitByAmmo(Act3Ammo& p_ammo, const Vector3&)
{
	return SelectNextDestination();
}

// FUNCTION: LEGO1 0x10040360
// FUNCTION: BETA10 0x10018c6a
MxResult Act3Cop::SelectNextDestination()
{
	LegoPathEdgeContainer* grec = NULL;
	Act3* a3 = (Act3*) m_world;

	MxMatrix local74(m_local2World);
	Vector3 local2c(local74[3]);
	Vector3 local20(local74[2]);

	Mx3DPointFloat local7c;
	float local18;
	LegoROI* bricksterROI = a3->m_brickster->GetROI();
	local7c = bricksterROI->GetWorldPosition();
	local7c -= local2c;

	float len = local7c.LenSquared();

	if (len < 144.0f) {
		local7c = a3->m_brickster->GetROI()->GetWorldPosition();
		Mx3DPointFloat local5c(a3->m_brickster->GetROI()->GetWorldDirection());
		LegoPathBoundary* boundary = a3->m_brickster->GetBoundary();

		grec = new LegoPathEdgeContainer();
		assert(grec);

		MxFloat local34;
		if (m_pathController->FindPath(
				grec,
				local2c,
				local20,
				m_boundary,
				local7c,
				local5c,
				boundary,
				LegoOrientedEdge::c_bit1,
				&local34
			) != SUCCESS) {
			delete grec;
			grec = NULL;
		}
	}

	if (grec == NULL) {
		for (MxS32 i = 0; i < MAX_DONUTS; i++) {
			Act3Ammo* donut = &a3->m_donuts[i];
			assert(donut);

			if (donut->IsValid()) {
				if (donut->GetActorState() == c_initial) {
					LegoROI* proi = donut->GetROI();
					assert(proi);
					MxMatrix locald0 = proi->GetLocal2World();
					Vector3 local88(locald0[3]);
					Mx3DPointFloat localec(local88);
					localec -= local2c;

					MxFloat locald8;
					LegoPathEdgeContainer* r2 = new LegoPathEdgeContainer();
					assert(r2);

					if (m_pathController->FindPath(
							r2,
							local2c,
							local20,
							m_boundary,
							local88,
							localec,
							donut->GetBoundary(),
							LegoOrientedEdge::c_bit1,
							&locald8
						) == SUCCESS) {
						if (grec == NULL || local18 > locald8) {
							if (grec != NULL) {
								delete grec;
							}

							grec = r2;
							local18 = locald8;
						}
					}

					if (grec != r2) {
						delete r2;
					}
				}
			}
		}
	}

	if (grec == NULL) {
		MxS32 random = rand() % (MxS32) sizeOfArray(g_copDest);
		Vector3 localf8(g_copDest[random].m_position);
		MxFloat local100;
		Vector3 local108(g_copDest[random].m_direction);

		grec = new LegoPathEdgeContainer();
		LegoPathBoundary* boundary = g_copDest[random].m_boundary;

		if (boundary != NULL) {
			if (m_pathController->FindPath(
					grec,
					local2c,
					local20,
					m_boundary,
					localf8,
					local108,
					boundary,
					LegoOrientedEdge::c_bit1,
					&local100
				) != SUCCESS) {
				delete grec;
				grec = NULL;
			}
		}
	}

	if (grec != NULL) {
		if (m_grec != NULL) {
			delete m_grec;
		}

		m_grec = grec;
		Mx3DPointFloat vecUnk;

		if (m_grec->size() == 0) {
			vecUnk = m_grec->m_position;
			m_boundary = m_grec->m_boundary;

			m_grec->m_direction = m_local2World[3];
			m_grec->m_direction -= vecUnk;
		}
		else {
			Mx3DPointFloat local128;
			LegoBoundaryEdge& back = m_grec->back();
			LegoEdge* edge = back.m_edge;

			Vector3* v1 = edge->CWVertex(*m_grec->m_boundary);
			Vector3* v2 = edge->CCWVertex(*m_grec->m_boundary);
			assert(v1 && v2);

			local128 = *v2;
			local128 -= *v1;
			local128 *= m_destScale;
			local128 += *v1;
			local128 *= -1.0f;
			local128 += m_grec->m_position;
			local128.Unitize();
			m_grec->m_direction = local128;

			LegoEdge* frontEdge = m_grec->front().m_edge;
			LegoPathBoundary* boundary = m_grec->front().m_boundary;

			Vector3* v3 = frontEdge->CWVertex(*boundary);
			Vector3* v4 = frontEdge->CCWVertex(*boundary);

			vecUnk = *v4;
			vecUnk -= *v3;
			vecUnk *= m_destScale;
			vecUnk += *v3;
		}

		Vector3 v1(m_local2World[0]);
		Vector3 v2(m_local2World[1]);
		Vector3 v3(m_local2World[2]);
		Vector3 v4(m_local2World[3]);

		v3 = v4;
		v3 -= vecUnk;
		v3.Unitize();
		v1.EqualsCross(v2, v3);
		v1.Unitize();
		v2.EqualsCross(v3, v1);

		CalculateSpline();
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x10040d20
// FUNCTION: BETA10 0x1001942c
MxResult Act3Cop::CalculateSpline()
{
	if (m_grec && !m_grec->HasPath()) {
		delete m_grec;
		m_grec = NULL;
		m_transformTime = Timer()->GetTime();
		SelectNextDestination();
		return SUCCESS;
	}
	else {
		return Act3Actor::CalculateSpline();
	}
}

// FUNCTION: LEGO1 0x10040e10
// FUNCTION: BETA10 0x10019516
Act3Brickster::Act3Brickster()
{
	m_world = NULL;
	m_pInfo = NULL;
	m_bInfo = NULL;
	m_shootAnim = NULL;
	m_state = 0;
	m_eatEndTime = 0.0f;
	m_nextHitSoundTime = 0.0f;

	SetActorState(c_disabled);
	m_pizzasEaten = 0;
	m_stateEndTime = 0.0f;

	m_buildingPosition.Clear();
}

// FUNCTION: LEGO1 0x10040f20
// FUNCTION: BETA10 0x10019663
Act3Brickster::~Act3Brickster()
{
	// empty
}

DECOMP_PAD_CALLS(Act3actorsParseAction, 0, 1)

// FUNCTION: LEGO1 0x10040ff0
// FUNCTION: BETA10 0x100196ff
void Act3Brickster::ParseAction(char* p_extra)
{
	m_world = CurrentWorld();

	LegoAnimActor::ParseAction(p_extra);

	((Act3*) m_world)->SetBrickster(this);

	for (MxS32 i = 0; i < m_animMaps.size(); i++) {
		if (m_animMaps[i]->GetWorldSpeed() == -1.0f) {
			m_shootAnim = m_animMaps[i];
		}
	}

	assert(m_shootAnim);
}

DECOMP_PAD(Act3actorsAnimate, 0, 1, 9)

// FUNCTION: LEGO1 0x10041050
// FUNCTION: BETA10 0x100197d7
void Act3Brickster::Animate(float p_time)
{
	if (m_transformTime <= m_eatEndTime && m_eatEndTime <= p_time) {
		SetWorldSpeed(5.0f);
	}

	if (m_state != 3 && m_state != 4) {
		Act3Actor::Animate(p_time);
	}

	if (m_nextHitSoundTime < p_time) {
		((Act3*) m_world)->TriggerHitSound(5);
		m_nextHitSoundTime = p_time + 15000.0f;
	}

	switch (m_state) {
	case 1:
		SelectNextTarget();
		break;
	case 2:
		m_pizzasEaten++;
		m_eatEndTime = p_time + 2000.0f;
		SetWorldSpeed(3.0f);

		assert(SoundManager()->GetCacheSoundManager());

		if (m_pizzasEaten >= 8) {
			((Act3*) m_world)->TriggerHitSound(6);
		}
		else {
			SoundManager()->GetCacheSoundManager()->Play("eatpz", NULL, FALSE);
		}

		SelectNextTarget();
		break;
	case 3:
		assert(m_shootAnim && m_pInfo);

		if (m_shootEndTime < p_time) {
			while (m_pInfo->m_counter) {
				PlantManager()->DecrementCounter(m_pInfo->m_entity);
			}

			assert(SoundManager()->GetCacheSoundManager());
			SoundManager()->GetCacheSoundManager()->Play("thpt", NULL, FALSE);
			m_pizzasEaten = 0;
			SelectNextTarget();
		}
		else {
			MxMatrix local70;
			local70 = m_local2World;

			Vector3 local14(local70[0]);
			Vector3 local28(local70[1]);
			Vector3 localc(local70[2]);
			Vector3 local20(local70[3]);

			localc = local20;
			localc -= m_pInfo->m_position;
			localc.Unitize();
			local14.EqualsCross(local28, localc);
			local14.Unitize();
			local28.EqualsCross(localc, local14);

			assert(!m_cameraFlag);

			LegoTreeNode* root = m_shootAnim->GetAnimTreePtr()->GetRoot();
			float time = p_time - (m_shootEndTime - m_shootAnim->GetDuration());

			for (MxS32 i = 0; i < root->GetNumChildren(); i++) {
				LegoROI::ApplyAnimationTransformation(root->GetChild(i), local70, time, m_shootAnim->GetROIMap());
			}
		}

		m_transformTime = p_time;
		break;
	case 4:
		assert(m_shootAnim && m_bInfo);

		if (m_shootEndTime < p_time) {
			((Act3*) m_world)->DisableHelicopterDot();
			m_pizzasEaten = 0;
			assert(SoundManager()->GetCacheSoundManager());
			SoundManager()->GetCacheSoundManager()->Play("thpt", NULL, FALSE);

			while (m_bInfo->m_counter > 0 || m_bInfo->m_counter == -1) {
				if (!BuildingManager()->DecrementCounter(m_bInfo)) {
					break;
				}
			}

			SelectNextTarget();
		}
		else {
			MxMatrix locale4;
			locale4 = m_local2World;

			Vector3 local88(locale4[0]);
			Vector3 local9c(locale4[1]);
			Vector3 local80(locale4[2]);
			Vector3 local94(locale4[3]);

			local80 = local94;
			assert(m_bInfo->entity && m_bInfo->entity->GetROI());

			local80 -= m_buildingPosition;
			local80.Unitize();
			local88.EqualsCross(local9c, local80);
			local88.Unitize();
			local9c.EqualsCross(local80, local88);

			assert(!m_cameraFlag);

			LegoTreeNode* root = m_shootAnim->GetAnimTreePtr()->GetRoot();
			float time = p_time - (m_shootEndTime - m_shootAnim->GetDuration());

			for (MxS32 i = 0; i < root->GetNumChildren(); i++) {
				LegoROI::ApplyAnimationTransformation(root->GetChild(i), locale4, time, m_shootAnim->GetROIMap());
			}
		}

		m_transformTime = p_time;
		break;
	case 5:
		if (m_grec == NULL) {
			assert(m_shootAnim && m_pInfo);
			m_state = 3;
			m_shootEndTime = p_time + m_shootAnim->GetDuration();
			assert(SoundManager()->GetCacheSoundManager());
			SoundManager()->GetCacheSoundManager()->Play("xarrow", NULL, FALSE);
		}
		else {
			CheckCopProximity();
		}
		break;
	case 6:
		if (m_grec == NULL) {
			assert(m_shootAnim && m_bInfo);
			m_state = 4;
			m_shootEndTime = p_time + m_shootAnim->GetDuration();
			assert(SoundManager()->GetCacheSoundManager());
			SoundManager()->GetCacheSoundManager()->Play("xarrow", NULL, FALSE);
			BuildingManager()->ScheduleAnimation(m_bInfo->entity, 0, FALSE, TRUE);
			m_buildingPosition = m_bInfo->entity->GetROI()->GetLocal2World()[3];
		}
		else {
			CheckCopProximity();
		}
		break;
	case 7:
	default:
		CheckCopProximity();
		break;
	case 8:
		m_stateEndTime = p_time + 10000.0f;
		m_state = 9;
		break;
	case 9:
		if (m_stateEndTime < p_time) {
			SelectNextTarget();
		}
		else if (m_stateEndTime - 9000.0f < p_time) {
			CheckCopProximity();
		}
		break;
	}
}

// FUNCTION: LEGO1 0x100416b0
// FUNCTION: BETA10 0x1001a299
MxResult Act3Brickster::HitActor(LegoPathActor* p_actor, MxBool p_bool)
{
	if (!p_bool) {
		return FAILURE;
	}

	Act3* a3 = (Act3*) m_world;
	LegoROI* r = p_actor->GetROI();
	assert(r);

	if (a3->m_cop1->GetROI() != r && a3->m_cop2->GetROI() != r) {
		if (!strncmp(r->GetName(), "pammo", 5)) {
			MxS32 index = -1;
			if (sscanf(r->GetName(), "pammo%d", &index) != 1) {
				assert(0);
			}

			assert(m_world);

			if (a3->m_pizzas[index].IsValid() && !a3->m_pizzas[index].IsSharkFood()) {
				a3->EatPizza(index);
			}

			m_state = 2;
			return SUCCESS;
		}
		else {
			return Act3Actor::HitActor(p_actor, p_bool);
		}
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100417a0
// FUNCTION: BETA10 0x1001a3cf
MxResult Act3Brickster::HitByAmmo(Act3Ammo& p_ammo, const Vector3&)
{
	if (m_pizzasEaten < 8) {
		return SelectNextTarget();
	}

	return SUCCESS;
}

DECOMP_PAD(Act3actorsSelectNextTarget, 0, 1, 0)
DECOMP_PAD_CALLS(Act3actorsSelectNextTarget, 1, 9)

// FUNCTION: LEGO1 0x100417c0
// FUNCTION: BETA10 0x1001a407
MxResult Act3Brickster::SelectNextTarget()
{
	m_pInfo = NULL;
	m_bInfo = NULL;
	m_state = 0;
	float local18;
	LegoPathEdgeContainer* grec = NULL;
	Act3* a3 = (Act3*) m_world;

	MxMatrix local70(m_local2World);
	Vector3 local28(local70[3]);
	Vector3 local20(local70[2]);

	if (m_pizzasEaten < 8 && m_stateEndTime + 5000.0f < m_transformTime) {
		for (MxS32 i = 0; i < MAX_PIZZAS; i++) {
			Act3Ammo* pizza = &a3->m_pizzas[i];
			assert(pizza);

			if (pizza->IsValid() && !pizza->IsSharkFood() && pizza->GetActorState() == c_initial) {
				LegoROI* proi = pizza->GetROI();
				assert(proi);

				MxMatrix locald0 = proi->GetLocal2World();
				MxFloat locald8;
				Vector3 local88(locald0[3]);
				Mx3DPointFloat localec(local88);
				localec -= local28;

				if (localec.LenSquared() > 1600.0f) {
					((Act3*) m_world)->m_shark->EatPizza(pizza);
					continue;
				}

				LegoPathEdgeContainer* r2 = new LegoPathEdgeContainer();
				assert(r2);

				if (m_pathController->FindPath(
						r2,
						local28,
						local20,
						m_boundary,
						local88,
						localec,
						pizza->GetBoundary(),
						LegoOrientedEdge::c_bit1,
						&locald8
					) == SUCCESS &&
					(grec == NULL || local18 > locald8)) {
					if (grec != NULL) {
						delete grec;
					}

					grec = r2;
					local18 = locald8;
				}

				if (grec != r2) {
					delete r2;
				}
			}
		}
	}

	if (grec == NULL) {
		MxS32 length = 0;
		LegoPlantInfo* pInfo = PlantManager()->GetInfoArray(length);
		Mx3DPointFloat local108;
		Mx3DPointFloat local138;
		MxS32 local120 = -1;
		MxU32 local110 = FALSE;
		LegoPathBoundary* localf4 = NULL;
		LegoBuildingInfo* bInfo = BuildingManager()->GetInfoArray(length);
		float local124;
		float local11c;

		for (MxS32 i = 0; i < length; i++) {
			if (bInfo[i].m_counter < 0 && bInfo[i].m_boundary != NULL && bInfo[i].entity != NULL) {
				if (i == 0 || (local120 != -1 && i == 15)) {
					continue;
				}

				local138 = Mx3DPointFloat(bInfo[i].m_x, bInfo[i].m_y, bInfo[i].m_z);
				local138 -= local28;
				local11c = local138.LenSquared();

				if (local120 < 0 || local11c < local124) {
					local124 = local11c;
					local110 = TRUE;
					local120 = i;
				}
			}
		}

		if (local120 != -1) {
			if (local110) {
				m_bInfo = &bInfo[local120];
				localf4 = m_bInfo->m_boundary;
				local108 = Mx3DPointFloat(m_bInfo->m_x, m_bInfo->m_y, m_bInfo->m_z);
			}
			else {
				m_pInfo = &pInfo[local120];
				localf4 = m_pInfo->m_boundary;
				local108 = Mx3DPointFloat(m_pInfo->m_x, m_pInfo->m_y, m_pInfo->m_z);
			}
		}

		if (localf4 != NULL) {
			assert(m_pInfo || m_bInfo);

			grec = new LegoPathEdgeContainer();
			local138 = local108;
			local138 -= local28;
			local138.Unitize();

			MxFloat local13c;

			if (m_pathController->FindPath(
					grec,
					local28,
					local20,
					m_boundary,
					local108,
					local138,
					localf4,
					LegoOrientedEdge::c_bit1,
					&local13c
				) != SUCCESS) {
				delete grec;
				grec = NULL;
#ifdef BETA10
				assert(0);
#endif
			}
		}
		else {
			((Act3*) m_world)->BadEnding(m_roi->GetLocal2World());
			return SUCCESS;
		}
	}

	if (grec != NULL) {
		Mx3DPointFloat local150;

		if (m_grec != NULL) {
			delete m_grec;
		}

		m_grec = grec;
		Mx3DPointFloat vecUnk;

		if (m_grec->size() == 0) {
			vecUnk = m_grec->m_position;
			m_boundary = m_grec->m_boundary;

			m_grec->m_direction = m_local2World[3];
			m_grec->m_direction -= vecUnk;

			local150 = m_grec->m_direction;
		}
		else {
			LegoBoundaryEdge& back = m_grec->back();
			LegoEdge* edge = back.m_edge;

			Vector3* v1 = edge->CWVertex(*m_grec->m_boundary);
			Vector3* v2 = edge->CCWVertex(*m_grec->m_boundary);
			assert(v1 && v2);

			local150 = *v2;
			local150 -= *v1;
			local150 *= m_destScale;
			local150 += *v1;
			local150 *= -1.0f;
			local150 += m_grec->m_position;
			local150.Unitize();
			m_grec->m_direction = local150;

			LegoEdge* frontEdge = m_grec->front().m_edge;
			LegoPathBoundary* boundary = m_grec->front().m_boundary;

			Vector3* v3 = frontEdge->CWVertex(*boundary);
			Vector3* v4 = frontEdge->CCWVertex(*boundary);

			vecUnk = *v4;
			vecUnk -= *v3;
			vecUnk *= m_destScale;
			vecUnk += *v3;
		}

		Vector3 v1(m_local2World[0]);
		Vector3 v2(m_local2World[1]);
		Vector3 v3(m_local2World[2]);
		Vector3 v4(m_local2World[3]);

		v3 = v4;
		v3 -= vecUnk;
		v3.Unitize();
		v1.EqualsCross(v2, v3);
		v1.Unitize();
		v2.EqualsCross(v3, v1);

		CalculateSpline();

		if (m_pInfo != NULL) {
			m_state = 5;
		}
		else if (m_bInfo != NULL) {
			m_state = 6;
		}
	}

	return SUCCESS;
}

DECOMP_PAD(Act3actorsCheckCopProximity, 0, 1, 4)
DECOMP_PAD_CALLS(Act3actorsCheckCopProximity, 0, 5)

// FUNCTION: LEGO1 0x10042300
// FUNCTION: BETA10 0x1001b017
MxS32 Act3Brickster::CheckCopProximity()
{
	Act3* a3 = (Act3*) m_world;

	assert(a3 && a3->m_cop1 && a3->m_cop2);
	assert(a3->m_cop1->GetROI() && a3->m_cop2->GetROI() && GetROI());

	Mx3DPointFloat local64[2];
	Mx3DPointFloat local38;
	Mx3DPointFloat local18;

	MxS32 local1c = 0;
	float local24[2];

	LegoROI* roi1 = a3->m_cop1->GetROI();
	local64[0] = roi1->GetLocal2World()[3];
	LegoROI* roi2 = a3->m_cop2->GetROI();
	local64[1] = roi2->GetLocal2World()[3];
	LegoROI* roi = GetROI();
	local38 = roi->GetLocal2World()[3];

	local18 = local64[0];
	local18 -= local38;
	local24[0] = local18.LenSquared();

	local18 = local64[1];
	local18 -= local38;
	local24[1] = local18.LenSquared();

	if (local24[1] < local24[0]) {
		local1c = 1;
	}

	float distance = local24[local1c];

	if (distance < 225.0f) {
		m_state = 8;

		if (m_grec != NULL) {
			delete m_grec;
			m_grec = NULL;
		}

		if (m_pInfo != NULL) {
			m_pInfo = NULL;
		}

		assert(m_boundary && m_destEdge && m_roi);

		LegoPathBoundary* boundaries[2];
		LegoOrientedEdge* maxE = NULL;
		boundaries[0] = m_boundary;

		if (m_destEdge->IsPointOnEdge(local38)) {
			boundaries[1] = (LegoPathBoundary*) m_destEdge->OtherFace(m_boundary);
		}
		else {
			boundaries[1] = NULL;
		}

		float local78, local98;
		for (MxS32 i = 0; i < (MxS32) sizeOfArray(boundaries); i++) {
			if (boundaries[i] != NULL) {
				for (MxS32 j = 0; j < boundaries[i]->GetNumEdges(); j++) {
					LegoOrientedEdge* e = boundaries[i]->GetEdges()[j];

					if (e->GetMask0x03()) {
						Mx3DPointFloat local94(*e->GetPointA());
						local94 += *e->GetPointB();
						local94 /= 2.0f;

						local18 = local94;
						local18 -= local64[local1c];
						local98 = local18.LenSquared();

						local94 -= local38;
						local18 = local64[local1c];
						local18 -= local38;

						if (maxE == NULL || (local18.Dot(local94, local18) < 0.0f && local78 < local98)) {
							maxE = e;
							m_boundary = boundaries[i];
							local78 = local98;
						}
					}
				}
			}
		}

		assert(maxE);
		m_destEdge = maxE;

		if (m_boundary != boundaries[0]) {
			m_destScale = 1.0 - m_destScale;
		}

		CalculateSpline();
	}

	return -1;
}

// FUNCTION: LEGO1 0x10042990
// FUNCTION: BETA10 0x1001b6e2
void Act3Brickster::SwitchBoundary(LegoPathBoundary*& p_boundary, LegoOrientedEdge*& p_edge, float& p_scale)
{
	if (m_state != 8) {
		m_boundary->SwitchBoundary(this, p_boundary, p_edge, p_scale);
	}
}

// FUNCTION: LEGO1 0x100429d0
// FUNCTION: BETA10 0x1001b75b
MxResult Act3Brickster::CalculateSpline()
{
	if (m_grec && !m_grec->HasPath()) {
		delete m_grec;
		m_grec = NULL;
		m_transformTime = Timer()->GetTime();
		return SUCCESS;
	}
	else {
		return Act3Actor::CalculateSpline();
	}
}

// FUNCTION: LEGO1 0x10042ab0
Act3Shark::Act3Shark()
{
	m_eatStartTime = 0.0f;
	m_nextPizza = NULL;
}

// FUNCTION: LEGO1 0x10042ce0
MxResult Act3Shark::EatPizza(Act3Ammo* p_ammo)
{
	p_ammo->SetSharkFood(TRUE);
	m_eatPizzas.push_back(p_ammo);
	return SUCCESS;
}

// FUNCTION: LEGO1 0x10042d40
void Act3Shark::Animate(float p_time)
{
	LegoROI** roiMap = m_eatAnim->GetROIMap();

	if (m_nextPizza == NULL) {
		if (m_eatPizzas.size() > 0) {
			m_nextPizza = m_eatPizzas.front();
			m_eatPizzas.pop_front();
			m_eatStartTime = p_time;
			roiMap[1] = m_nextPizza->GetROI();
			m_pizzaPosition = roiMap[1]->GetLocal2World()[3];
			roiMap[1]->SetVisibility(TRUE);
			roiMap[2]->SetVisibility(TRUE);
		}

		if (m_nextPizza == NULL) {
			return;
		}
	}

	float time = m_eatStartTime + m_eatAnim->GetDuration();

	if (time > p_time) {
		float duration = p_time - m_eatStartTime;

		if (duration < 0) {
			duration = 0;
		}

		if (m_eatAnim->GetDuration() < duration) {
			duration = m_eatAnim->GetDuration();
		}

		MxMatrix mat;
		mat.SetIdentity();

		Vector3 vec(mat[3]);
		vec = m_pizzaPosition;

		LegoTreeNode* node = m_eatAnim->GetAnimTreePtr()->GetRoot();
		LegoROI::ApplyAnimationTransformation(node, mat, duration, m_eatAnim->GetROIMap());
	}
	else {
		roiMap[1] = m_unk0x38;
		((Act3*) m_world)->RemovePizza(*m_nextPizza);
		m_nextPizza = NULL;
		roiMap[1]->SetVisibility(FALSE);
		roiMap[2]->SetVisibility(FALSE);
	}
}

// FUNCTION: LEGO1 0x10042f30
void Act3Shark::ParseAction(char* p_extra)
{
	LegoPathActor::ParseAction(p_extra);

	m_world = CurrentWorld();

	char value[256];
	if (KeyValueStringParse(value, g_strANIMATION, p_extra)) {
		char* token = strtok(value, g_parseExtraTokens);

		while (token != NULL) {
			LegoLocomotionAnimPresenter* presenter =
				(LegoLocomotionAnimPresenter*) m_world->Find("LegoAnimPresenter", token);

			if (presenter != NULL) {
				token = strtok(NULL, g_parseExtraTokens);

				if (token != NULL) {
					presenter->CreateROIAndBuildMap(this, atof(token));
				}
			}

			token = strtok(NULL, g_parseExtraTokens);
		}
	}

	((Act3*) m_world)->SetShark(this);
	m_eatAnim = m_animMaps[0];
	m_unk0x38 = m_eatAnim->m_roiMap[1];
	m_unk0x38->SetVisibility(FALSE);
	m_world->PlaceActor(this);
}

DECOMP_PAD(Act3actorsEnd, 0, 4, 7)
