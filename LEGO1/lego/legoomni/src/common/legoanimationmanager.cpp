
#undef PADAAAAAAAAAAAAAAAAAAAAAAAAA
#undef PADBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
#include "decomp.h"
#undef PADCCCCCCC
#include "mxtypes.h"
#include "legolocations.h"
#include "compat.h"
#include "mxstl/stlcompat.h"
#undef PADDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD
#include "mxcore.h"
#include "mxatom.h"
#include "mxdsobject.h"
#undef PADEEE
#include "legoanimationmanager.h"

#include "3dmanager/lego3dmanager.h"
#include "anim/legoanim.h"
#include "define.h"
#include "legoanimmmpresenter.h"
#include "legoanimpresenter.h"
#include "legocharactermanager.h"
#include "legoendanimnotificationparam.h"
#include "legoentitylist.h"
#include "legoextraactor.h"
#include "legogamestate.h"
#include "legomain.h"
#include "legonavcontroller.h"
#include "legoroilist.h"
#include "legosoundmanager.h"
#include "legovideomanager.h"
#include "legoworld.h"
#include "misc.h"
#include "mxbackgroundaudiomanager.h"
#include "mxdebug.h"
#include "mxmisc.h"
#include "mxnotificationmanager.h"
#include "mxticklemanager.h"
#include "mxtimer.h"
#include "mxutilities.h"
#include "realtime/realtime.h"
#include "viewmanager/viewmanager.h"

#include <io.h>
#include <vec.h>
#include "decomp_pad.h"

inline void LegoTranInfoList::Append(LegoTranInfo* p_obj)
{
	MxListEntry<LegoTranInfo*>* last = this->m_last;
	MxListEntry<LegoTranInfo*>* newEntry = new MxListEntry<LegoTranInfo*>(p_obj, last);

	if (last) {
		last->SetNext(newEntry);
	}
	else {
		this->m_first = newEntry;
	}

	this->m_last = newEntry;
	this->m_count++;
}

DECOMP_SIZE_ASSERT(LegoAnimationManager, 0x500)
DECOMP_SIZE_ASSERT(LegoAnimationManager::Character, 0x18)
DECOMP_SIZE_ASSERT(LegoAnimationManager::Vehicle, 0x08)
DECOMP_SIZE_ASSERT(LegoAnimationManager::Extra, 0x18)
DECOMP_SIZE_ASSERT(LegoTranInfo, 0x78)
DECOMP_SIZE_ASSERT(AnimState, 0x1c)
DECOMP_SIZE_ASSERT(AnimInfo, 0x30)
DECOMP_SIZE_ASSERT(ModelInfo, 0x30)

// GLOBAL: LEGO1 0x100d8b28
const MxU8 g_actorMasks[] = {0, 1, 2, 4, 8, 16};

// GLOBAL: LEGO1 0x100f6d20
LegoAnimationManager::Vehicle g_vehicles[] = {
	{"bikebd", 0, FALSE},
	{"bikepg", 0, FALSE},
	{"bikerd", 0, FALSE},
	{"bikesy", 0, FALSE},
	{"motoni", 0, FALSE},
	{"motola", 0, FALSE},
	{"board", 0, FALSE}
};

// GLOBAL: LEGO1 0x100f6d58
const char* g_cycles[11][17] = {
	{"CNs001xx",
	 "CNs002xx",
	 "CNs003xx",
	 "CNs004xx",
	 "CNs005xx",
	 "CNs007xx",
	 "CNs006xx",
	 "CNs008xx",
	 "CNs009xx",
	 "CNs010xx",
	 "CNs011xx",
	 "CNs012xx",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001Pe",
	 "CNs002Pe",
	 "CNs003Pe",
	 "CNs004Pe",
	 "CNs005Pe",
	 "CNs007Pe",
	 "CNs006Pe",
	 "CNs008Pe",
	 "CNs009Pe",
	 "CNs010Pe",
	 "CNs001sk",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001Ma",
	 "CNs002Ma",
	 "CNs003Ma",
	 "CNs004Ma",
	 "CNs005Ma",
	 "CNs007Ma",
	 "CNs006Ma",
	 "CNs008Ma",
	 "CNs009Ma",
	 "CNs010Ma",
	 "CNs0x4Ma",
	 NULL,
	 NULL,
	 "CNs011Ma",
	 "CNs012Ma",
	 "CNs013Ma",
	 NULL},
	{"CNs001Pa",
	 "CNs002Pa",
	 "CNs003Pa",
	 "CNs004Pa",
	 "CNs005Pa",
	 "CNs007Pa",
	 "CNs006Pa",
	 "CNs008Pa",
	 "CNs009Pa",
	 "CNs010Pa",
	 "CNs0x4Pa",
	 NULL,
	 NULL,
	 "CNs011Pa",
	 "CNs012Pa",
	 "CNs013Pa",
	 NULL},
	{"CNs001Ni",
	 "CNs002Ni",
	 "CNs003Ni",
	 "CNs004Ni",
	 "CNs005Ni",
	 "CNs007Ni",
	 "CNs006Ni",
	 "CNs008Ni",
	 "CNs009Ni",
	 "CNs010Ni",
	 "CNs011Ni",
	 "CNsx11Ni",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001La",
	 "CNs002La",
	 "CNs003La",
	 "CNs004La",
	 "CNs005La",
	 "CNs007La",
	 "CNs006La",
	 "CNs008La",
	 "CNs009La",
	 "CNs010La",
	 "CNs011La",
	 "CNsx11La",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001Br",
	 "CNs002Br",
	 "CNs003Br",
	 "CNs004Br",
	 "CNs005Br",
	 "CNs007Br",
	 "CNs006Br",
	 "CNs008Br",
	 "CNs009Br",
	 "CNs010Br",
	 "CNs011Br",
	 "CNs900Br",
	 "CNs901Br",
	 "CNs011Br",
	 "CNs012Br",
	 "CNs013Br",
	 "CNs014Br"},
	{"CNs001xx",
	 "CNs002xx",
	 "CNs003xx",
	 "CNs004xx",
	 "CNs005xx",
	 "CNs007xx",
	 "CNs006xx",
	 "CNs008xx",
	 "CNs009xx",
	 "CNs010xx",
	 "CNs001Bd",
	 "CNs012xx",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001xx",
	 "CNs002xx",
	 "CNs003xx",
	 "CNs004xx",
	 "CNs005xx",
	 "CNs007xx",
	 "CNs006xx",
	 "CNs008xx",
	 "CNs009xx",
	 "CNs010xx",
	 "CNs001Pg",
	 "CNs012xx",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001xx",
	 "CNs002xx",
	 "CNs003xx",
	 "CNs004xx",
	 "CNs005xx",
	 "CNs007xx",
	 "CNs006xx",
	 "CNs008xx",
	 "CNs009xx",
	 "CNs010xx",
	 "CNs001Rd",
	 "CNs012xx",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL},
	{"CNs001xx",
	 "CNs002xx",
	 "CNs003xx",
	 "CNs004xx",
	 "CNs005xx",
	 "CNs007xx",
	 "CNs006xx",
	 "CNs008xx",
	 "CNs009xx",
	 "CNs010xx",
	 "CNs001Sy",
	 "CNs012xx",
	 NULL,
	 NULL,
	 NULL,
	 NULL,
	 NULL}
};

// GLOBAL: LEGO1 0x100f7048
// GLOBAL: BETA10 0x101e1ee8
LegoAnimationManager::Character g_characters[47] = {
	{"pepper", FALSE, 6, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 50, 1},
	{"mama", FALSE, -1, 0, FALSE, FALSE, FALSE, 1500, 20000, FALSE, 0, 2},
	{"papa", FALSE, -1, 0, FALSE, FALSE, FALSE, 1500, 20000, FALSE, 0, 3},
	{"nick", FALSE, 4, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 20, 4},
	{"laura", FALSE, 5, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 20, 5},
	{"brickstr", FALSE, -1, 0, FALSE, FALSE, FALSE, 1000, 20000, FALSE, 0, 6},
	{"studs", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"rhoda", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"valerie", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"snap", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"pt", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"mg", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"bu", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"ml", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"nu", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"na", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"cl", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"en", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"re", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"ro", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"d1", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"d2", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"d3", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"d4", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"l1", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"l2", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"l3", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"l4", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"l5", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"l6", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"b1", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"b2", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"b3", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"b4", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"cm", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"gd", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"rd", FALSE, 2, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 50, 9},
	{"pg", FALSE, 1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 50, 8},
	{"bd", FALSE, 0, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 100, 7},
	{"sy", FALSE, 3, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 100, 10},
	{"gn", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"df", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"bs", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"lt", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"st", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"bm", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0},
	{"jk", FALSE, -1, 0, FALSE, FALSE, TRUE, 1500, 20000, FALSE, 0, 0}
};

// GLOBAL: LEGO1 0x100f74b0
float g_speedDistanceTable[6][3] = {
	{10.0f, -1.0f, 1.0f},
	{7.0f, 144.0f, 100.0f},
	{5.0f, 100.0f, 36.0f},
	{3.0f, 36.0f, 25.0f},
	{1.0f, 25.0f, 16.0f},
	{-1.0f, 16.0f, 2.0f}
};

// GLOBAL: LEGO1 0x100f74f8
MxS32 g_legoAnimationManagerConfig = 1;

// GLOBAL: LEGO1 0x100f74fc
// GLOBAL: BETA10 0x101e2398
undefined4 g_unk0x100f74fc = 0;

// GLOBAL: LEGO1 0x100f7500
float g_averageFrameTime = 0.1f;

// GLOBAL: LEGO1 0x100f7504
MxS32 g_pathWalkingModeSelector = 0;

DECOMP_PAD(LegoanimationmanagerconfigureLegoAnimationManager, 0, 8, 0)

// FUNCTION: LEGO1 0x1005eb50
void LegoAnimationManager::configureLegoAnimationManager(MxS32 p_legoAnimationManagerConfig)
{
	g_legoAnimationManagerConfig = p_legoAnimationManagerConfig;
}

// FUNCTION: LEGO1 0x1005eb60
// FUNCTION: BETA10 0x1003f940
LegoAnimationManager::LegoAnimationManager()
{
	m_indexCounter = 0;
	m_animState = NULL;
	m_roiList = NULL;

	Init();

	NotificationManager()->Register(this);
	TickleManager()->RegisterClient(this, 10);
}

// FUNCTION: LEGO1 0x1005ed30
// FUNCTION: BETA10 0x1003fa27
LegoAnimationManager::~LegoAnimationManager()
{
	TickleManager()->UnregisterClient(this);

	StopAnimations(FALSE);

	for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		LegoROI* roi = m_extras[i].roi;

		if (roi != NULL) {
			LegoPathActor* actor = CharacterManager()->GetExtraActor(roi->GetName());

			if (actor != NULL && actor->GetController() != NULL && CurrentWorld() != NULL) {
				CurrentWorld()->RemoveActor(actor);
				actor->SetController(NULL);
			}

			CharacterManager()->ReleaseActor(roi);
		}
	}

	if (m_tranInfoList != NULL) {
		delete m_tranInfoList;
	}

	if (m_tranInfoList2 != NULL) {
		delete m_tranInfoList2;
	}

	DeleteAnimations();

	if (m_roiList != NULL) {
		ReleaseAllActorROIs();
		delete m_roiList;
	}

	NotificationManager()->Unregister(this);
}

// FUNCTION: LEGO1 0x1005ee80
// FUNCTION: BETA10 0x1003fbc0
void LegoAnimationManager::Reset(MxBool p_und)
{
	m_animationsActive = FALSE;

	if (p_und && m_animState != NULL) {
		m_animState->Reset();
	}

	MxBool suspended = m_suspended;
	Suspend();

	if (m_tranInfoList != NULL) {
		delete m_tranInfoList;
	}

	if (m_tranInfoList2 != NULL) {
		delete m_tranInfoList2;
	}

	DeleteAnimations();
	Init();

	m_suspended = suspended;
	m_suspendedEnableCamAnims = m_enableCamAnims;
	m_suspendedExtrasEnabled = m_extrasEnabled;
	m_suspendedAnimationsActive = m_animationsActive;
}

// FUNCTION: LEGO1 0x1005ef10
// FUNCTION: BETA10 0x1003fc7a
void LegoAnimationManager::Suspend()
{
	m_animState = (AnimState*) GameState()->GetState("AnimState");
	if (m_animState == NULL) {
		m_animState = (AnimState*) GameState()->CreateState("AnimState");
	}

	if (m_worldId == LegoOmni::e_act1) {
		m_animState->InitFromAnims(m_animCount, m_anims, m_lastExtraCharacterId);
	}

	if (!m_suspended) {
		m_suspended = TRUE;
		m_suspendedEnableCamAnims = m_enableCamAnims;
		m_suspendedExtrasEnabled = m_extrasEnabled;
		m_suspendedAnimationsActive = m_animationsActive;
		m_animationsActive = FALSE;

		StopAnimations(FALSE);

		MxS32 i;
		for (i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
			LegoROI* roi = m_extras[i].roi;

			if (roi != NULL) {
				LegoPathActor* actor = CharacterManager()->GetExtraActor(roi->GetName());

				if (actor != NULL && actor->GetController() != NULL) {
					actor->GetController()->RemoveActor(actor);
					actor->SetController(NULL);
				}

				CharacterManager()->ReleaseActor(roi);
			}

			if (m_extras[i].m_hasVehicle) {
				m_extras[i].m_hasVehicle = FALSE;

				MxS32 vehicleId = g_characters[m_extras[i].m_characterId].m_vehicleId;
				if (vehicleId >= 0) {
					g_vehicles[vehicleId].m_inUse = FALSE;

					LegoROI* roi = Lego()->FindROI(g_vehicles[vehicleId].m_name);
					if (roi != NULL) {
						roi->SetVisibility(FALSE);
					}
				}
			}

			m_extras[i].roi = NULL;
			m_extras[i].m_characterId = -1;
			m_extras[i].m_speed = -1.0f;
		}

		m_animIndex = 0;
		m_animSequenceActive = FALSE;
		m_enableCamAnims = FALSE;
		m_extrasEnabled = FALSE;
		m_extraCount = 0;
		m_unk0x401 = FALSE;

		for (i = 0; i < sizeOfArray(g_characters); i++) {
			g_characters[i].m_inExtras = FALSE;
		}
	}
}

// FUNCTION: LEGO1 0x1005f0b0
// FUNCTION: BETA10 0x1003fefe
void LegoAnimationManager::Resume()
{
	if (m_suspended) {
		m_lastExtraSpawnTime = m_lastExtraUpdateTime = m_lastAnimTime = Timer()->GetTime();
		m_extraSpawnInterval = 5000;
		m_enableCamAnims = m_suspendedEnableCamAnims;
		m_extrasEnabled = m_suspendedExtrasEnabled;
		m_animationsActive = m_suspendedAnimationsActive;
		m_suspended = FALSE;
	}
}

// FUNCTION: LEGO1 0x1005f130
// FUNCTION: BETA10 0x1003ffb7
void LegoAnimationManager::Init()
{
	m_animationsActive = FALSE;
	m_worldId = LegoOmni::e_undefined;
	m_animCount = 0;
	m_anims = NULL;
	m_animIndex = 0;
	m_animSequenceActive = FALSE;
	m_tranInfoList = NULL;
	m_tranInfoList2 = NULL;
	m_maxAllowedExtras = g_legoAnimationManagerConfig <= 1 ? 10 : 20;

	MxS32 i;
	for (i = 0; i < (MxS32) sizeOfArray(m_soundPresenters); i++) {
		m_soundPresenters[i] = NULL;
		m_soundDelays[i] = 0;
	}

	for (i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		m_extras[i].roi = NULL;
		m_extras[i].m_characterId = -1;
		m_extras[i].m_speed = -1.0f;
		m_extras[i].m_hasVehicle = FALSE;
	}

	m_soundsReady = FALSE;
	m_animRunning = FALSE;
	m_enableCamAnims = TRUE;
	m_lastExtraCharacterId = 0;
	m_extrasEnabled = FALSE;
	m_extraCount = 0;
	m_numAllowedExtras = 5;
	m_animRangeStart = 0;
	m_animRangeEnd = 0;
	m_unk0x401 = FALSE;
	m_suspended = FALSE;
	m_transitionActive = FALSE;
	m_transitionInfo = NULL;
	m_lastExtraSpawnTime = m_lastExtraUpdateTime = m_lastAnimTime = Timer()->GetTime();
	m_extraSpawnInterval = 5000;

	for (i = 0; i < sizeOfArray(g_characters); i++) {
		g_characters[i].m_active = FALSE;
		g_characters[i].m_inExtras = FALSE;
	}

	for (i = 0; i < sizeOfArray(g_vehicles); i++) {
		g_vehicles[i].m_available = FALSE;
		g_vehicles[i].m_inUse = FALSE;
	}

	if (m_roiList != NULL) {
		ReleaseAllActorROIs();
		delete m_roiList;
	}

	m_roiList = new LegoROIList();
}

// FUNCTION: LEGO1 0x1005f6d0
// FUNCTION: BETA10 0x100401e7
void LegoAnimationManager::SetExtrasEnabled(MxBool p_enable)
{
	if (m_suspended) {
		m_suspendedExtrasEnabled = p_enable;
	}
	else {
		m_extrasEnabled = p_enable;

		if (!m_extrasEnabled) {
			PurgeExtra(TRUE);
		}
	}
}

// FUNCTION: LEGO1 0x1005f700
// FUNCTION: BETA10 0x1004024c
void LegoAnimationManager::EnableCamAnims(MxBool p_enableCamAnims)
{
	if (m_suspended) {
		m_suspendedEnableCamAnims = p_enableCamAnims;
	}
	else {
		m_enableCamAnims = p_enableCamAnims;
	}
}

// FUNCTION: LEGO1 0x1005f720
// FUNCTION: BETA10 0x10040291
MxResult LegoAnimationManager::LoadWorldInfo(LegoOmni::World p_worldId)
{
	MxResult result = FAILURE;
	MxS32 i, j, k;

	if (m_worldId != p_worldId) {
		if (m_tranInfoList != NULL) {
			delete m_tranInfoList;
			m_tranInfoList = NULL;
		}

		if (m_tranInfoList2 != NULL) {
			delete m_tranInfoList2;
			m_tranInfoList2 = NULL;
		}

		for (i = 0; i < (MxS32) sizeOfArray(m_soundPresenters); i++) {
			m_soundPresenters[i] = NULL;
			m_soundDelays[i] = 0;
		}

		m_soundsReady = FALSE;
		m_animRunning = FALSE;
		m_transitionActive = FALSE;
		m_transitionInfo = NULL;

		for (j = 0; j < sizeOfArray(g_characters); j++) {
			g_characters[j].m_active = FALSE;
		}

		m_animState = (AnimState*) GameState()->GetState("AnimState");
		if (m_animState == NULL) {
			m_animState = (AnimState*) GameState()->CreateState("AnimState");
		}

		if (m_worldId == LegoOmni::e_act1) {
			m_animState->InitFromAnims(m_animCount, m_anims, m_lastExtraCharacterId);
		}

		DeleteAnimations();

		LegoFile storage;

		if (p_worldId == LegoOmni::e_undefined) {
			result = SUCCESS;
			goto done;
		}

		char filename[128];
		char path[1024];
		sprintf(filename, "lego\\data\\%sinf.dta", Lego()->GetWorldName(p_worldId));
		sprintf(path, "%s", MxOmni::GetHD());

		if (path[strlen(path) - 1] != '\\') {
			strcat(path, "\\");
		}

		strcat(path, filename);

		if (_access(path, 4)) {
			sprintf(path, "%s", MxOmni::GetCD());

			if (path[strlen(path) - 1] != '\\') {
				strcat(path, "\\");
			}

			strcat(path, filename);

			if (_access(path, 4)) {
				goto done;
			}
		}

		if (storage.Open(path, LegoFile::c_read) == FAILURE) {
			goto done;
		}

		MxU32 version;
		if (storage.Read(&version, sizeof(MxU32)) == FAILURE) {
			goto done;
		}

		if (version != 3) {
			OmniError("World animation version mismatch", 0);
			goto done;
		}

		if (storage.Read(&m_animCount, sizeof(MxU16)) == FAILURE) {
			goto done;
		}

		m_anims = new AnimInfo[m_animCount];
		assert(m_anims);
		memset(m_anims, 0, m_animCount * sizeof(*m_anims));

		for (j = 0; j < m_animCount; j++) {
			if (ReadAnimInfo(&storage, &m_anims[j]) == FAILURE) {
				goto done;
			}

			m_anims[j].m_characterIndex = GetCharacterIndex(&m_anims[j].animName[strlen(m_anims[j].animName) - 2]);
			m_anims[j].m_enabled = FALSE;

			for (k = 0; k < 3; k++) {
				m_anims[j].m_vehicleIds[k] = -1;
			}

			if (m_anims[j].m_location == -1) {
				for (MxS32 l = 0; l < m_anims[j].m_modelCount; l++) {
					MxS32 index = GetCharacterIndex(m_anims[j].models[l].modelName);

					if (index >= 0) {
						g_characters[index].m_active = TRUE;
					}
				}
			}

			MxS32 count = 0;
			for (MxS32 m = 0; m < m_anims[j].m_modelCount; m++) {
				MxU32 n;

				if (FindVehicle(m_anims[j].models[m].modelName, n) && m_anims[j].models[m].m_isVehicle) {
					m_anims[j].m_vehicleIds[count++] = n;
					if (count > 3) {
						break;
					}
				}
			}
		}

		m_worldId = p_worldId;
		assert(!m_tranInfoList);
		m_tranInfoList = new LegoTranInfoList();
		m_tranInfoList2 = new LegoTranInfoList();

		GetAnimationRange(-1, m_animRangeStart, m_animRangeEnd);

		result = SUCCESS;
		m_animationsActive = TRUE;

		if (m_suspended) {
			m_suspendedEnableCamAnims = m_enableCamAnims;
			m_suspendedExtrasEnabled = m_extrasEnabled;
			m_suspendedAnimationsActive = TRUE;
			m_enableCamAnims = FALSE;
			m_extrasEnabled = FALSE;
			m_animationsActive = FALSE;
		}

		if (p_worldId == 0) {
			m_animState->CopyToAnims(m_animCount, m_anims, m_lastExtraCharacterId);
		}
	}

done:
	if (result == FAILURE) {
		DeleteAnimations();
	}

	return result;
}

// FUNCTION: LEGO1 0x10060140
// FUNCTION: BETA10 0x10040c2e
MxBool LegoAnimationManager::FindVehicle(const char* p_name, MxU32& p_index)
{
	for (MxS32 i = 0; i < sizeOfArray(g_vehicles); i++) {
		if (!strcmpi(p_name, g_vehicles[i].m_name)) {
			p_index = i;
			return TRUE;
		}
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10060180
// FUNCTION: BETA10 0x10040c94
MxResult LegoAnimationManager::ReadAnimInfo(LegoStorage* p_storage, AnimInfo* p_info)
{
	MxResult result = FAILURE;
	MxU8 length;
	MxS32 i, j;

	if (p_storage->Read(&length, sizeof(MxU8)) == FAILURE) {
		goto done;
	}

	p_info->animName = new char[length + 1];
	assert(p_info->animName);

	if (p_storage->Read(p_info->animName, length) == FAILURE) {
		goto done;
	}

	p_info->animName[length] = 0;
	if (p_storage->Read(&p_info->m_objectId, sizeof(MxU32)) == FAILURE) {
		goto done;
	}

	if (p_storage->Read(&p_info->m_location, sizeof(MxS16)) == FAILURE) {
		goto done;
	}
	if (p_storage->Read(&p_info->m_hasUserActor, sizeof(MxU8)) == FAILURE) {
		goto done;
	}
	if (p_storage->Read(&p_info->m_unk0x0b, sizeof(MxU8)) == FAILURE) {
		goto done;
	}
	if (p_storage->Read(&p_info->m_actorMask, sizeof(MxU8)) == FAILURE) {
		goto done;
	}
	if (p_storage->Read(&p_info->m_unk0x0d, sizeof(MxU8)) == FAILURE) {
		goto done;
	}

	for (i = 0; i < (MxS32) sizeOfArray(p_info->m_bounds); i++) {
		if (p_storage->Read(&p_info->m_bounds[i], sizeof(float)) != SUCCESS) {
			goto done;
		}
	}

	if (p_storage->Read(&p_info->m_modelCount, sizeof(MxU8)) == FAILURE) {
		goto done;
	}

	p_info->models = new ModelInfo[p_info->m_modelCount];
	assert(p_info->models);
	memset(p_info->models, 0, p_info->m_modelCount * sizeof(*p_info->models));

	for (j = 0; j < p_info->m_modelCount; j++) {
		if (ReadModelInfo(p_storage, &p_info->models[j]) == FAILURE) {
			goto done;
		}
	}

	result = SUCCESS;

done:
	return result;
}

// FUNCTION: LEGO1 0x10060310
// FUNCTION: BETA10 0x10040fad
MxResult LegoAnimationManager::ReadModelInfo(LegoStorage* p_storage, ModelInfo* p_info)
{
	MxResult result = FAILURE;
	MxU8 length;

	if (p_storage->Read(&length, sizeof(MxU8)) == FAILURE) {
		goto done;
	}

	p_info->modelName = new char[length + 1];
	assert(p_info->modelName);

	if (p_storage->Read(p_info->modelName, length) == FAILURE) {
		goto done;
	}

	p_info->modelName[length] = 0;
	if (p_storage->Read(&p_info->m_unk0x04, sizeof(MxU8)) == FAILURE) {
		goto done;
	}

	if (p_storage->Read(p_info->m_location, 3 * sizeof(float)) != SUCCESS) {
		goto done;
	}
	if (p_storage->Read(p_info->m_direction, 3 * sizeof(float)) != SUCCESS) {
		goto done;
	}
	if (p_storage->Read(p_info->m_up, 3 * sizeof(float)) != SUCCESS) {
		goto done;
	}
	if (p_storage->Read(&p_info->m_isVehicle, sizeof(MxU8)) == FAILURE) {
		goto done;
	}

	result = SUCCESS;

done:
	return result;
}

DECOMP_PAD(LegoanimationmanagerDeleteAnimations, 0, 2, 4)

// FUNCTION: LEGO1 0x100603c0
// FUNCTION: BETA10 0x10041156
void LegoAnimationManager::DeleteAnimations()
{
	MxBool suspended = m_suspended;

	if (m_anims != NULL) {
		for (MxS32 i = 0; i < m_animCount; i++) {
			delete[] m_anims[i].animName;

			if (m_anims[i].models != NULL) {
				for (MxS32 j = 0; j < m_anims[i].m_modelCount; j++) {
					delete[] m_anims[i].models[j].modelName;
				}

				delete[] m_anims[i].models;
			}
		}

		delete[] m_anims;
	}

	Init();
	m_suspended = suspended;
}

// FUNCTION: LEGO1 0x10060480
// FUNCTION: BETA10 0x100412a9
void LegoAnimationManager::EnableCharacters(const LegoChar* p_characterNames[], MxU32 p_numCharacterNames)
{
	for (MxS32 i = 0; i < p_numCharacterNames; i++) {
		for (MxS32 j = 0; j < sizeOfArray(g_characters); j++) {
			if (!stricmp(g_characters[j].m_name, p_characterNames[i])) {
				g_characters[j].m_enabled = TRUE;
			}
		}
	}
}

// FUNCTION: LEGO1 0x100604d0
// FUNCTION: BETA10 0x10041335
void LegoAnimationManager::EnableAllCharacters(MxBool p_enabled)
{
	for (MxS32 i = 0; i < sizeOfArray(g_characters); i++) {
		g_characters[i].m_enabled = p_enabled;
	}
}

DECOMP_PAD_CALLS(LegoanimationmanagerEnableAnimations, 4, 3)

// FUNCTION: LEGO1 0x100604f0
// FUNCTION: BETA10 0x1004137b
void LegoAnimationManager::EnableAnimations(MxS32 p_objectIds[], MxU32 p_numObjectIds)
{
	for (MxS32 i = 0; i < p_numObjectIds; i++) {
		for (MxS32 j = 0; j < m_animCount; j++) {
			if (m_anims[j].m_objectId == p_objectIds[i]) {
				m_anims[j].m_enabled = TRUE;
			}
		}
	}
}

// FUNCTION: LEGO1 0x10060540
// FUNCTION: BETA10 0x1004140f
void LegoAnimationManager::EnableAllAnimations(MxBool p_enabled)
{
	for (MxS32 i = 0; i < m_animCount; i++) {
		m_anims[i].m_enabled = p_enabled;
	}
}

// FUNCTION: LEGO1 0x10060570
// FUNCTION: BETA10 0x10041463
void LegoAnimationManager::SetAnimSequenceActive(MxBool p_active)
{
	m_animRunning = FALSE;
	m_transitionActive = FALSE;
	m_transitionInfo = NULL;

	if (m_animSequenceActive != p_active) {
		m_animSequenceActive = p_active;

		if (m_animSequenceActive) {
			while (StartAnimation(m_animIndex, TRUE, NULL, TRUE, NULL, FALSE, TRUE, TRUE, TRUE) == FAILURE) {
				m_animIndex++;

				if (m_animIndex >= m_animCount) {
					m_animSequenceActive = FALSE;
					m_animIndex = 0;
					break;
				}
			}
		}
	}
}

// FUNCTION: LEGO1 0x100605e0
// FUNCTION: BETA10 0x1004152b
MxResult LegoAnimationManager::StartAnimation(
	MxU32 p_index,
	MxBool p_hasUserActor,
	MxMatrix* p_matrix,
	MxBool p_bool1,
	LegoROI* p_roi,
	MxBool p_bool2,
	MxBool p_bool3,
	MxBool p_bool4,
	MxBool p_bool5
)
{
	MxResult result = FAILURE;

	if (m_worldId != LegoOmni::e_undefined && p_index < m_animCount && m_tranInfoList != NULL) {
		PurgeExtra(FALSE);
		LoadTransitionSounds();

		MxDSAction action;
		AnimInfo& animInfo = m_anims[p_index];

		if (!p_bool1) {
			if (m_animRunning || !animInfo.m_enabled) {
				return FAILURE;
			}

			if (HasOverlappingActor(animInfo)) {
				return FAILURE;
			}

			if (IsAnimationUnavailable(animInfo)) {
				return FAILURE;
			}
		}

		ReleaseModels(animInfo);

		LegoTranInfo* tranInfo = new LegoTranInfo();
		tranInfo->m_animInfo = &animInfo;
		tranInfo->m_index = ++m_indexCounter;
		tranInfo->m_unk0x10 = 0;
		tranInfo->m_roi = p_roi;
		tranInfo->m_location = m_anims[p_index].m_location;
		tranInfo->m_hasUserActor = p_hasUserActor;
		tranInfo->m_objectId = animInfo.m_objectId;
		tranInfo->m_enableSound = p_bool2;

		if (p_matrix != NULL) {
			tranInfo->m_transform = new MxMatrix(*p_matrix);
		}

		tranInfo->m_soundPresenters = m_soundPresenters;
		tranInfo->m_soundDelays = m_soundDelays;
		tranInfo->m_localActors = p_bool3;
		tranInfo->m_applyLocal2World = p_bool4;

		if (m_tranInfoList != NULL) {
			m_tranInfoList->Append(tranInfo);
		}

		char buf[256];
		sprintf(buf, "%s:%d", g_strANIMMAN_ID, tranInfo->m_index);

		action.SetAtomId(*Lego()->GetWorldAtom(m_worldId));
		action.SetObjectId(animInfo.m_objectId);
		action.SetInstance(-1);
		action.AppendExtra(strlen(buf) + 1, buf);

		if (StartActionIfInitialized(action) == SUCCESS) {
			BackgroundAudioManager()->LowerVolume();
			tranInfo->m_flags |= LegoTranInfo::c_bit2;
			animInfo.m_playCount++;
			m_lastAnimTime = Timer()->GetTime();

			if (p_bool5) {
				StartCameraTransition(tranInfo, m_lastAnimTime);
			}
			else if (p_hasUserActor) {
				LegoPathActor* actor = UserActor();

				if (actor != NULL) {
					actor->SetActorState(LegoPathActor::c_disabled);
					actor->SetWorldSpeed(0.0f);
				}
			}

			m_animRunning = TRUE;
			result = SUCCESS;
		}
	}

	return result;
}

DECOMP_PAD_CALLS(LegoanimationmanagerStartActionByObjectId, 5, 5)

// FUNCTION: LEGO1 0x100609f0
// FUNCTION: BETA10 0x10041a38
MxResult LegoAnimationManager::StartActionByObjectId(MxU32 p_objectId, MxMatrix* p_matrix, MxBool p_und1, MxBool p_und2)
{
	MxResult result = FAILURE;
	MxDSAction action;

	PurgeExtra(FALSE);

	LegoTranInfo* info = new LegoTranInfo();
	info->m_animInfo = NULL;
	info->m_index = ++m_indexCounter;
	info->m_unk0x10 = 0;
	info->m_roi = NULL;
	info->m_location = -1;
	info->m_hasUserActor = FALSE;
	info->m_objectId = p_objectId;

	if (p_matrix != NULL) {
		info->m_transform = new MxMatrix(*p_matrix);
	}

	LoadTransitionSounds();

	info->m_soundPresenters = m_soundPresenters;
	info->m_soundDelays = m_soundDelays;
	info->m_localActors = p_und1;
	info->m_applyLocal2World = p_und2;

	if (m_tranInfoList != NULL) {
		m_tranInfoList->Append(info);
	}

	char buf[256];
	sprintf(buf, "%s:%d", g_strANIMMAN_ID, info->m_index);

	action.SetAtomId(*Lego()->GetWorldAtom(m_worldId));
	action.SetObjectId(p_objectId);
	action.SetInstance(-1);
	action.AppendExtra(strlen(buf) + 1, buf);

	if (StartActionIfInitialized(action) == SUCCESS) {
		BackgroundAudioManager()->LowerVolume();
		info->m_flags |= LegoTranInfo::c_bit2;
		m_animRunning = TRUE;
		m_lastAnimTime = Timer()->GetTime();
		result = SUCCESS;
	}

	return result;
}

// FUNCTION: LEGO1 0x10060d00
// FUNCTION: BETA10 0x10041d6a
MxResult LegoAnimationManager::StartEntityAction(MxDSAction& p_dsAction, LegoEntity* p_entity)
{
	MxResult result = FAILURE;
	LegoROI* roi = p_entity->GetROI();
	assert(roi);

	if (p_entity->GetType() == LegoEntity::e_actor) {
		LegoPathActor* actor = CharacterManager()->GetExtraActor(roi->GetName());

		if (actor) {
			LegoPathController* controller = actor->GetController();

			if (controller) {
				controller->RemoveActor(actor);
				actor->SetController(NULL);

				for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
					if (m_extras[i].roi == roi) {
						MxS32 characterId = m_extras[i].m_characterId;
						g_characters[characterId].m_available = TRUE;
						MxS32 vehicleId = g_characters[characterId].m_vehicleId;

						if (vehicleId >= 0) {
							g_vehicles[vehicleId].m_inUse = FALSE;
						}
						break;
					}
				}
			}
		}
	}

	if (LegoOmni::GetInstance()->StartActionIfInitialized(p_dsAction) == SUCCESS) {
		result = SUCCESS;
	}

	return result;
}

// FUNCTION: LEGO1 0x10060dc0
// FUNCTION: BETA10 0x10041f2c
MxResult LegoAnimationManager::StartAnimationForObject(
	MxU32 p_objectId,
	MxMatrix* p_matrix,
	MxBool p_param3,
	MxU8 p_param4,
	LegoROI* p_roi,
	MxBool p_param6,
	MxBool p_param7,
	MxBool p_param8,
	MxBool p_param9
)
{
	MxResult result = FAILURE;
	MxBool found = FALSE;

	if (!Lego()->m_initialized) {
		return SUCCESS;
	}

	for (MxS32 i = 0; i < m_animCount; i++) {
		if (m_anims[i].m_objectId == p_objectId) {
			found = TRUE;
			MxBool unk0x0a;

			switch (p_param4) {
			case e_fromAnimation:
				unk0x0a = m_anims[i].m_hasUserActor;
				break;
			case e_userActor:
				unk0x0a = TRUE;
				break;
			default:
				unk0x0a = FALSE;
				break;
			}

			result = StartAnimation(i, unk0x0a, p_matrix, p_param3, p_roi, p_param6, p_param7, p_param8, p_param9);
			break;
		}
	}

	if (!found && p_param3 != FALSE) {
		result = StartActionByObjectId(p_objectId, p_matrix, p_param7, p_param8);
	}

	return result;
}

// FUNCTION: LEGO1 0x10060eb0
// FUNCTION: BETA10 0x1004206c
void LegoAnimationManager::CameraTriggerFire(LegoPathActor* p_actor, MxBool, MxU32 p_location, MxBool p_bool)
{
	if (!Lego()->m_initialized) {
		return;
	}

	if (!m_enableCamAnims || m_animRunning) {
		MxTrace(
			"AnimMan:CameraTriggerFire rejected: %s\n",
			m_animRunning ? "anim still running" : "cam anims disabled"
		);
		return;
	}

	LegoLocation* location = LegoNavController::GetLocation(p_location);

	if (location != NULL) {
		if (location->m_frequency == 0) {
			return;
		}

		if (location->m_unk0x5c && location->m_frequency < rand() % 100) {
			MxTrace("AnimMan:CameraTriggerFire rejected: frequency check\n");
			return;
		}
	}

	MxU16 unk0x0e, unk0x10;
	if (GetAnimationRange(p_location, unk0x0e, unk0x10) == SUCCESS) {
		MxU16 index = unk0x0e;
		MxBool success = FALSE;
		MxU16 i;
		MxU32 unk0x22 = -1;

		for (i = unk0x0e; i <= unk0x10; i++) {
			AnimInfo& animInfo = m_anims[i];

			if ((p_bool || !HasOverlappingActor(animInfo)) && !IsAnimationUnavailable(animInfo) && animInfo.m_enabled &&
				animInfo.m_playCount < unk0x22) {
				if ((animInfo.m_playCount != 0 && *animInfo.animName == 'i') || *animInfo.animName == 'I') {
					continue;
				}

				index = i;
				unk0x22 = animInfo.m_playCount;
				success = TRUE;
			}
		}

		if (success) {
			StartAnimation(index, m_anims[index].m_hasUserActor, NULL, TRUE, NULL, FALSE, TRUE, TRUE, TRUE);
			location->m_unk0x5c = TRUE;
		}
	}
}

#ifdef BETA10
// FUNCTION: BETA10 0x100422cc
void LegoAnimationManager::StopAnimations(MxBool p_und)
{
	UpdateCameraTransition(-1);

	if (m_tranInfoList != NULL) {
		LegoTranInfoListCursor cursor(m_tranInfoList);
		LegoTranInfo* tranInfo;

		while (cursor.Next(tranInfo)) {
			if (tranInfo->m_hasUserActor && tranInfo->m_location != -1) {
				MxTrace("Releasing user from %d\n", tranInfo->m_objectId);

				if (tranInfo->m_presenter != NULL) {
					tranInfo->m_presenter->RestoreUserActor();
				}

				tranInfo->m_hasUserActor = FALSE;
			}
			else {
				MxTrace("Stopping %d\n", tranInfo->m_objectId);

				if (tranInfo->m_presenter != NULL) {
					tranInfo->m_presenter->FinishAction();
				}
			}
		}
	}

	m_animRunning = FALSE;
	m_lastAnimTime = Timer()->GetTime();
}
#else
// The compiler counts the unused copies of the parameters before it removes them,
// and StopAnimations depends on that.
inline void RestoreBackgroundVolume(MxBool p_enableSound, MxBool p_lowered)
{
	MxBool& enableSound = p_enableSound;
	MxBool& lowered = p_lowered;
	BackgroundAudioManager()->RaiseVolume();
}

// FUNCTION: LEGO1 0x10061010
void LegoAnimationManager::StopAnimations(MxBool p_und)
{
	MxBool animRunning = FALSE;
	UpdateCameraTransition(-1);

	if (m_tranInfoList != NULL) {
		LegoTranInfoListCursor cursor(m_tranInfoList);
		LegoTranInfo* tranInfo;

		while (cursor.Next(tranInfo)) {
			if (tranInfo->m_presenter) {
				MxU32 flags = tranInfo->m_flags;
				MxBool lowered = tranInfo->m_flags & LegoTranInfo::c_bit2;

				// LINE: LEGO1 0x100610e6
				if (tranInfo->m_hasUserActor && tranInfo->m_location != -1 && p_und) {
					if (tranInfo->m_presenter->GetPresenter() &&
						tranInfo->m_presenter->GetPresenter()->GetAnimation() &&
						tranInfo->m_presenter->GetPresenter()->GetAnimation()->GetCamAnim()) {
						if (flags & LegoTranInfo::c_bit2) {
							RestoreBackgroundVolume(tranInfo->m_enableSound, lowered);
							tranInfo->m_flags &= ~LegoTranInfo::c_bit2;
						}

						tranInfo->m_presenter->FinishAction();
					}
					else {
						MxTrace("Releasing user from %d\n", tranInfo->m_objectId);
						// LINE: LEGO1 0x10061137
						tranInfo->m_presenter->RestoreUserActor();
						animRunning = TRUE;
					}
					tranInfo->m_hasUserActor = FALSE;
				}
				else {
					if (flags & LegoTranInfo::c_bit2) {
						// LINE: LEGO1 0x10061150
						RestoreBackgroundVolume(tranInfo->m_enableSound, lowered);
						tranInfo->m_flags &= ~LegoTranInfo::c_bit2;
					}

					MxTrace("Stopping %d\n", tranInfo->m_objectId);
					tranInfo->m_presenter->FinishAction();
				}
			}
			else {
				if (m_tranInfoList2 != NULL) {
					LegoTranInfoListCursor cursor(m_tranInfoList2);
					if (!cursor.Find(tranInfo)) {
						m_tranInfoList2->Append(tranInfo);
					}
				}

				animRunning = TRUE;
			}
		}
	}

	m_animRunning = animRunning;
	m_lastAnimTime = Timer()->GetTime();
}
#endif

// FUNCTION: LEGO1 0x10061530
void LegoAnimationManager::FlushTransitionInfos()
{
	if (m_tranInfoList2 != NULL) {
		LegoTranInfoListCursor cursor(m_tranInfoList2);
		LegoTranInfo* tranInfo;

		while (cursor.Next(tranInfo)) {
			LegoTranInfoListCursor cursor2(m_tranInfoList);

			if (cursor2.Find(tranInfo)) {
				if (tranInfo->m_presenter != NULL) {
					if (tranInfo->m_flags & LegoTranInfo::c_bit2) {
						BackgroundAudioManager()->RaiseVolume();
						tranInfo->m_flags &= ~LegoTranInfo::c_bit2;
					}

					tranInfo->m_presenter->FinishAction();
					cursor.Detach();
				}
			}
			else {
				cursor.Detach();
			}
		}
	}
}

// FUNCTION: LEGO1 0x100617c0
// FUNCTION: BETA10 0x1004240b
MxResult LegoAnimationManager::GetAnimationRange(MxS32 p_location, MxU16& p_animRangeStart, MxU16& p_animRangeEnd)
{
	MxResult result = FAILURE;
	MxU16 unk0x0e = 0;
	MxU16 unk0x10 = 0;
	MxBool success = FALSE;

	if (p_location == -1) {
		MxS32 i;

		for (i = 0; i < m_animCount; i++) {
			if (m_anims[i].m_location == p_location) {
				unk0x0e = i;
				success = TRUE;
				break;
			}
		}

		if (success) {
			for (; i < m_animCount; i++) {
				if (m_anims[i].m_location == p_location) {
					unk0x10 = i;
				}
				else {
					break;
				}
			}
		}
	}
	else {
		MxS32 i;

		for (i = 0; i < m_animCount; i++) {
			if (m_anims[i].m_location == -1) {
				break;
			}

			if (m_anims[i].m_location == p_location) {
				unk0x0e = i;
				success = TRUE;
				break;
			}
		}

		if (success) {
			for (; i < m_animCount; i++) {
				if (m_anims[i].m_location == p_location) {
					unk0x10 = i;
				}
				else {
					break;
				}
			}
		}
	}

	if (success) {
		p_animRangeStart = unk0x0e;
		p_animRangeEnd = unk0x10;
		result = SUCCESS;
	}

	return result;
}

// FUNCTION: LEGO1 0x100618f0
// FUNCTION: BETA10 0x100425f0
LegoTranInfo* LegoAnimationManager::GetTranInfo(MxU32 p_index)
{
	if (m_tranInfoList != NULL) {
		LegoTranInfoListCursor cursor(m_tranInfoList);
		LegoTranInfo* tranInfo;

		while (cursor.Next(tranInfo)) {
			if (tranInfo->m_index == p_index) {
				return tranInfo;
			}
		}
	}

	return NULL;
}

DECOMP_PAD(LegoanimationmanagerNotify, 0, 4, 0)

// FUNCTION: LEGO1 0x100619f0
// FUNCTION: BETA10 0x100426b1
MxLong LegoAnimationManager::Notify(MxParam& p_param)
{
	if (((MxNotificationParam&) p_param).GetSender() == this) {
		if (((MxNotificationParam&) p_param).GetNotification() == c_notificationEndAnim) {
			StartAnimation(m_animIndex, TRUE, NULL, TRUE, NULL, FALSE, TRUE, TRUE, TRUE);
		}
	}
	else if (((MxNotificationParam&) p_param).GetNotification() == c_notificationEndAnim && m_tranInfoList != NULL) {
		LegoTranInfoListCursor cursor(m_tranInfoList);
		LegoTranInfo* tranInfo;

		MxU32 index = ((LegoEndAnimNotificationParam&) p_param).GetIndex();
		MxBool found = FALSE;

		while (cursor.Next(tranInfo)) {
			if (tranInfo->m_index == index) {
				if (m_transitionActive && m_transitionInfo == tranInfo) {
					UpdateCameraTransition(-1);
				}

				if (tranInfo->m_flags & LegoTranInfo::c_bit2) {
					BackgroundAudioManager()->RaiseVolume();
				}

				m_animRunning = FALSE;
				m_lastAnimTime = Timer()->GetTime();

				found = TRUE;
				cursor.Detach();
				delete tranInfo;

				for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
					LegoROI* roi = m_extras[i].roi;

					if (roi != NULL) {
						LegoExtraActor* actor = CharacterManager()->GetExtraActor(roi->GetName());
						if (actor != NULL) {
							actor->Restart();
						}
					}
				}

				break;
			}
		}

		if (m_animSequenceActive && found) {
			m_animIndex++;

			if (m_animCount <= m_animIndex) {
				m_animSequenceActive = FALSE;
			}
			else {
				LegoEndAnimNotificationParam param(c_notificationEndAnim, this, 0);
				NotificationManager()->Send(this, param);
			}
		}
	}

	return 0;
}

// FUNCTION: LEGO1 0x10061cc0
// FUNCTION: BETA10 0x1004293c
MxResult LegoAnimationManager::Tickle()
{
	FlushTransitionInfos();

	if (!m_animationsActive) {
		return SUCCESS;
	}

	LegoPathActor* actor = UserActor();
	LegoROI* roi;
	double elapsedSeconds;

	if (actor == NULL || (roi = actor->GetROI()) == NULL) {
		return SUCCESS;
	}

	if (m_unk0x401) {
		for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
			LegoROI* roi = m_extras[i].roi;

			if (roi != NULL && m_extras[i].m_unk0x0d) {
				LegoPathActor* actor = CharacterManager()->GetExtraActor(roi->GetName());

				if (actor != NULL && actor->GetController() != NULL) {
					actor->GetController()->RemoveActor(actor);
					actor->SetController(NULL);
				}

				CharacterManager()->ReleaseActor(roi);

				if (m_extras[i].m_hasVehicle) {
					m_extras[i].m_hasVehicle = FALSE;

					MxS32 vehicleId = g_characters[m_extras[i].m_characterId].m_vehicleId;
					if (vehicleId >= 0) {
						g_vehicles[vehicleId].m_inUse = FALSE;

						LegoROI* roi = Lego()->FindROI(g_vehicles[vehicleId].m_name);
						if (roi != NULL) {
							roi->SetVisibility(FALSE);
						}
					}
				}

				m_extras[i].roi = NULL;
				g_characters[m_extras[i].m_characterId].m_inExtras = FALSE;
				g_characters[m_extras[i].m_characterId].m_available = FALSE;
				m_extras[i].m_characterId = -1;
				m_extras[i].m_unk0x0d = FALSE;
				m_extraCount--;
			}
		}

		m_unk0x401 = FALSE;
	}

	MxLong time = Timer()->GetTime();
	float speed = actor->GetWorldSpeed();

	UpdateCameraTransition(time);

	if (!m_animRunning && time - m_lastAnimTime > 10000 && speed < g_speedDistanceTable[0][0] &&
		speed > g_speedDistanceTable[5][0]) {
		LegoPathBoundary* boundary = actor->GetBoundary();

		Mx3DPointFloat position(roi->GetWorldPosition());
		Mx3DPointFloat direction(roi->GetWorldDirection());

		MxU8 unk0x0c = 0;
		MxU8 actorId = GameState()->GetActorId();

		if (actorId <= LegoActor::e_laura) {
			unk0x0c = g_actorMasks[actorId];
		}

		for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
			LegoROI* roi = m_extras[i].roi;

			if (roi != NULL) {
				MxU16 result =
					FindBestAnimation(roi, direction, position, boundary, speed, unk0x0c, m_extras[i].m_hasVehicle);

				if (result) {
					MxMatrix mat;
					mat = roi->GetLocal2World();

					if (StartAnimation(result & USHRT_MAX, FALSE, &mat, TRUE, roi, FALSE, TRUE, TRUE, TRUE) ==
						SUCCESS) {
						m_lastAnimTime = time;
						return SUCCESS;
					}
				}
			}
		}
	}

	if (time - m_lastExtraUpdateTime > 1000) {
		UpdateExtras();
		m_lastExtraUpdateTime = time;
	}

	if (time - m_lastExtraSpawnTime < m_extraSpawnInterval) {
		return SUCCESS;
	}

	m_extraSpawnInterval = (rand() * 10000 / RAND_MAX) + 5000;
	m_lastExtraSpawnTime = time;

	if (time - m_lastAnimTime > 10000) {
		AddExtra(-1, FALSE);
	}

	elapsedSeconds = VideoManager()->GetElapsedSeconds();

	if (elapsedSeconds < 1.0 && elapsedSeconds > 0.01) {
		g_averageFrameTime = (g_averageFrameTime * 2.0 + elapsedSeconds) / 3.0;

		if (elapsedSeconds > 0.2 && m_numAllowedExtras > 2) {
			m_numAllowedExtras--;
		}
		else if (g_averageFrameTime < 0.16 && m_numAllowedExtras < m_maxAllowedExtras) {
			m_numAllowedExtras++;
		}
	}

	return SUCCESS;
}

DECOMP_PAD(LegoanimationmanagerFindBestAnimation, 0, 0, 3)

// FUNCTION: LEGO1 0x10062110
// FUNCTION: BETA10 0x10042f41
MxU16 LegoAnimationManager::FindBestAnimation(
	LegoROI* p_roi,
	Vector3& p_direction,
	Vector3& p_position,
	LegoPathBoundary* p_boundary,
	float p_speed,
	MxU8 p_actorMask,
	MxBool p_hasVehicle
)
{
	LegoPathActor* actor = (LegoPathActor*) p_roi->GetEntity();

	if (actor != NULL && actor->GetBoundary() == p_boundary && actor->GetActorState() == LegoPathActor::c_initial) {
		if (GetViewManager()->IsBoundingBoxInFrustum(p_roi->GetWorldBoundingBox())) {
			Mx3DPointFloat direction(p_roi->GetWorldDirection());

			if (direction.Dot(direction, p_direction) > 0.707) {
				Mx3DPointFloat position(p_roi->GetWorldPosition());

				position -= p_position;
				float len = position.LenSquared();
				float min, max;

				for (MxU32 i = 0; i < sizeOfArray(g_speedDistanceTable); i++) {
					if (g_speedDistanceTable[i][0] < p_speed) {
						max = g_speedDistanceTable[i][1];
						min = g_speedDistanceTable[i][2];
						break;
					}
				}

				if (len < max && len > min) {
					MxS8 index = GetCharacterIndex(p_roi->GetName());

					for (MxU16 i = m_animRangeStart; i <= m_animRangeEnd; i++) {
						if (m_anims[i].m_characterIndex == index && m_anims[i].m_actorMask & p_actorMask &&
							m_anims[i].m_enabled) {
							MxS32 vehicleId = g_characters[index].m_vehicleId;
							if (vehicleId >= 0) {
								MxBool found = FALSE;

								for (MxS32 j = 0; j < (MxS32) sizeOfArray(m_anims[i].m_vehicleIds); j++) {
									if (m_anims[i].m_vehicleIds[j] == vehicleId) {
										found = TRUE;
										break;
									}
								}

								if (p_hasVehicle != found) {
									continue;
								}
							}

							MxU16 result = i;
							MxU16 unk0x22 = m_anims[i].m_playCount;

							for (i++; i <= m_animRangeEnd; i++) {
								if (m_anims[i].m_characterIndex == index && m_anims[i].m_actorMask & p_actorMask &&
									m_anims[i].m_enabled && m_anims[i].m_playCount < unk0x22) {
									result = i;
									unk0x22 = m_anims[i].m_playCount;
								}
							}

							return result;
						}
					}
				}
			}
		}
	}

	return 0;
}

// FUNCTION: LEGO1 0x10062360
// FUNCTION: BETA10 0x100432dd
MxS8 LegoAnimationManager::GetCharacterIndex(const char* p_name)
{
	MxS8 i;

	for (i = 0; i < sizeOfArray(g_characters); i++) {
		if (!strnicmp(p_name, g_characters[i].m_name, 2)) {
			return i;
		}
	}

	return -1;
}

// FUNCTION: LEGO1 0x100623a0
// FUNCTION: BETA10 0x10043342
MxBool LegoAnimationManager::HasOverlappingActor(AnimInfo& p_info)
{
	LegoWorld* world = CurrentWorld();

	if (world != NULL) {
		LegoEntityList* entityList = world->GetEntityList();

		if (entityList != NULL) {
			Mx3DPointFloat position(p_info.m_bounds[0], p_info.m_bounds[1], p_info.m_bounds[2]);
			float und = p_info.m_bounds[3];

			LegoEntityListCursor cursor(entityList);
			LegoEntity* entity;
			LegoPathActor* actor = UserActor();

			while (cursor.Next(entity)) {
				if (entity != actor && entity->IsA("LegoPathActor")) {
					LegoROI* roi = entity->GetROI();

					if (roi->GetVisibility() && IsROIInRange(position, und, roi)) {
						if (!ModelExists(p_info, roi->GetName())) {
							return TRUE;
						}
					}
				}
			}
		}
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10062520
// FUNCTION: BETA10 0x100434bf
MxBool LegoAnimationManager::ModelExists(AnimInfo& p_info, const char* p_name)
{
	ModelInfo* models = p_info.models;
	MxU8 modelCount = p_info.m_modelCount;

	if (models != NULL && modelCount) {
		for (MxU8 i = 0; i < modelCount; i++) {
			if (!strcmpi(models[i].modelName, p_name)) {
				return TRUE;
			}
		}
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10062580
// FUNCTION: BETA10 0x10043552
void LegoAnimationManager::ReleaseModels(AnimInfo& p_info)
{
	ModelInfo* models = p_info.models;
	MxU8 modelCount = p_info.m_modelCount;

	if (models != NULL && modelCount) {
		for (MxU8 i = 0; i < modelCount; i++) {
			LegoPathActor* actor = CharacterManager()->GetExtraActor(models[i].modelName);

			if (actor) {
				LegoPathController* controller = actor->GetController();

				if (controller) {
					controller->RemoveActor(actor);
					actor->SetController(NULL);

					for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
						if (m_extras[i].roi == actor->GetROI()) {
							MxS32 characterId = m_extras[i].m_characterId;
							g_characters[characterId].m_available = TRUE;
							MxS32 vehicleId = g_characters[characterId].m_vehicleId;

							if (vehicleId >= 0) {
								g_vehicles[vehicleId].m_inUse = FALSE;
							}
							break;
						}
					}
				}
			}
		}
	}
}

// FUNCTION: LEGO1 0x10062650
// FUNCTION: BETA10 0x100436e2
MxBool LegoAnimationManager::IsROIInRange(Mx3DPointFloat& p_position, float p_und, LegoROI* p_roi)
{
	if (p_roi != NULL) {
		Mx3DPointFloat position(p_position);
		position -= p_roi->GetWorldPosition();

		float len = position.LenSquared();
		if (len <= 0.0f) {
			return TRUE;
		}

		len = sqrt((double) len);
		if (p_roi->GetWorldBoundingSphere().Radius() + p_und >= len) {
			return TRUE;
		}
	}

	return FALSE;
}

DECOMP_PAD(LegoanimationmanagerIsAnimationUnavailable, 0, 4, 2)

// FUNCTION: LEGO1 0x10062710
// FUNCTION: BETA10 0x10043787
MxBool LegoAnimationManager::IsAnimationUnavailable(AnimInfo& p_info)
{
	MxU8 und = 0;
	MxU8 actorId = GameState()->GetActorId();

	if (actorId <= LegoActor::e_laura) {
		und = g_actorMasks[actorId];
	}

	if (!(und & p_info.m_actorMask)) {
		return TRUE;
	}

	if (ModelExists(p_info, GameState()->GetActorName())) {
		return TRUE;
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10062770
// FUNCTION: BETA10 0x1004381a
void LegoAnimationManager::LoadTransitionSounds()
{
	if (!m_soundsReady) {
		LegoWorld* world = CurrentWorld();

		if (world != NULL) {
			m_soundPresenters[1] = (MxPresenter*) world->Find("MxSoundPresenter", "TransitionSound1");
			m_soundPresenters[0] = (MxPresenter*) world->Find("MxSoundPresenter", "TransitionSound2");
			m_soundDelays[1] = 200;
			m_soundDelays[0] = 750;
			m_soundsReady = TRUE;
		}
	}
}

// FUNCTION: LEGO1 0x100627d0
// FUNCTION: BETA10 0x1004389d
void LegoAnimationManager::PurgeExtra(MxBool p_und)
{
	ViewManager* viewManager = GetViewManager();

	if (!p_und && viewManager == NULL) {
		return;
	}

	MxLong time = Timer()->GetTime();

	for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		LegoROI* roi = m_extras[i].roi;

		if (roi != NULL) {
			MxU16 prefix = *(MxU16*) roi->GetName();
			MxLong und = ((m_numAllowedExtras - 2) * 280000 / 18) + 20000;
			MxBool maOrPa = prefix == TWOCC('m', 'a') || prefix == TWOCC('p', 'a');

			if ((p_und && !maOrPa) ||
				(g_characters[m_extras[i].m_characterId].m_unk0x10 >= 0 && time - m_extras[i].m_spawnTime > und &&
				 CharacterManager()->GetRefCount(roi) == 1 &&
				 !viewManager->IsBoundingBoxInFrustum(roi->GetWorldBoundingBox()))) {
				m_extraCount--;

				LegoPathActor* actor = CharacterManager()->GetExtraActor(roi->GetName());
				if (actor != NULL && actor->GetController() != NULL) {
					actor->GetController()->RemoveActor(actor);
					actor->SetController(NULL);
				}

				CharacterManager()->ReleaseActor(roi);

				if (m_extras[i].m_hasVehicle) {
					m_extras[i].m_hasVehicle = FALSE;

					MxS32 vehicleId = g_characters[m_extras[i].m_characterId].m_vehicleId;
					if (vehicleId >= 0) {
						g_vehicles[vehicleId].m_inUse = FALSE;

						LegoROI* roi = Lego()->FindROI(g_vehicles[vehicleId].m_name);
						if (roi != NULL) {
							roi->SetVisibility(FALSE);
						}
					}
				}

				m_extras[i].roi = NULL;
				g_characters[m_extras[i].m_characterId].m_inExtras = FALSE;
				g_characters[m_extras[i].m_characterId].m_available = FALSE;
				m_extras[i].m_characterId = -1;
			}
		}
	}
}

// FUNCTION: BETA10 0x10043b8f
void LegoAnimationManager::MarkExtraForRemoval(LegoExtraActor* p_actor)
{
	LegoROI* roi = p_actor->GetROI();

	for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		if (m_extras[i].roi == roi) {
			m_extras[i].m_unk0x0d = TRUE;
			m_unk0x401 = TRUE;
			break;
		}
	}
}

// FUNCTION: LEGO1 0x100629b0
// FUNCTION: BETA10 0x10043c10
void LegoAnimationManager::AddExtra(MxS32 p_location, MxBool p_und)
{
	LegoLocation::Boundary* boundary = NULL;

	if (!p_und && (m_animRunning || !m_extrasEnabled)) {
		MxTrace("AnimMan::AddExtra: rejected (%s)\n", m_animRunning ? "anim running" : "extras disabled");
		return;
	}

	LegoWorld* world = CurrentWorld();
	if (world == NULL) {
		return;
	}

	PurgeExtra(FALSE);

	LegoPathActor* actor = UserActor();
	if (actor != NULL && actor->GetWorldSpeed() > 20.0f) {
		MxTrace("AnimMan::AddExtra: rejected (user speed to high)\n");
		return;
	}

	MxU32 i;
	for (i = 0; i < m_numAllowedExtras; i++) {
		if (m_extras[i].roi == NULL) {
			break;
		}
	}

	if (i == m_numAllowedExtras) {
		MxTrace("AnimMan::AddExtra: rejected (maxed out at %d extras)\n", i);
		return;
	}

	MxU8 pathWalkingMode = rand() % 2 != 0 ? 1 : 2;
	MxBool bool1, bool2;

	switch (g_pathWalkingModeSelector % 4) {
	case 0:
		bool1 = FALSE;
		bool2 = FALSE;
		break;
	case 1:
		bool1 = FALSE;
		bool2 = TRUE;
		break;
	default:
		bool1 = TRUE;
		bool2 = FALSE;
		break;
	}

	if (p_location < 0) {
		boundary = new LegoLocation::Boundary;

		if (!FindHiddenEdgePair(boundary, pathWalkingMode == 2, bool2)) {
			delete boundary;
			boundary = NULL;
		}
	}
	else {
		LegoLocation* location = LegoNavController::GetLocation(p_location);

		if (location != NULL) {
			if (location->m_boundaryA.m_unk0x10 || IsLocationOutsideView(location->m_boundaryA, world)) {
				boundary = &location->m_boundaryA;
			}
			else if (location->m_boundaryB.m_unk0x10 || IsLocationOutsideView(location->m_boundaryB, world)) {
				boundary = &location->m_boundaryB;
			}
		}

		bool1 = FALSE;
	}

	if (boundary == NULL) {
		MxTrace("AnimMan::AddExtra: rejected (can't find good location)\n");
		return;
	}

	for (i = 0; i < m_numAllowedExtras; i++) {
		if (m_extras[i].roi == NULL) {
			m_lastExtraCharacterId++;

			if (m_lastExtraCharacterId >= sizeOfArray(g_characters)) {
				m_lastExtraCharacterId = 0;
			}

			MxU32 characterIdStart = m_lastExtraCharacterId;

			MxBool active;
			if (bool1) {
				active = TRUE;
			}
			else {
				active = rand() % 100 < 50;
			}

			while (!g_characters[m_lastExtraCharacterId].m_canBeExtra ||
				   !g_characters[m_lastExtraCharacterId].m_enabled || g_characters[m_lastExtraCharacterId].m_inExtras ||
				   g_characters[m_lastExtraCharacterId].m_active != active ||
				   CharacterManager()->Exists(g_characters[m_lastExtraCharacterId].m_name)) {
				m_lastExtraCharacterId++;

				if (m_lastExtraCharacterId >= sizeOfArray(g_characters)) {
					m_lastExtraCharacterId = 0;
				}

				if (m_lastExtraCharacterId == characterIdStart) {
					MxTrace("AnimMan::AddExtra: rejected (can't find appropriate character)\n");
					return;
				}
			}

			m_extras[i].roi = CharacterManager()->GetActorROI(g_characters[m_lastExtraCharacterId].m_name, TRUE);
			assert(m_extras[i].roi);

			LegoExtraActor* actor = CharacterManager()->GetExtraActor(g_characters[m_lastExtraCharacterId].m_name);

			switch (g_pathWalkingModeSelector++ % 4) {
			case 0:
				actor->SetPathWalkingMode(pathWalkingMode != 1 ? 1 : 2);
				break;
			case 1: {
				actor->SetPathWalkingMode(pathWalkingMode);
				MxS32 src = boundary->src;
				boundary->src = boundary->m_dest;
				boundary->m_dest = src;
				break;
			}
			default:
				actor->SetPathWalkingMode(pathWalkingMode);
				break;
			}

			if (world->PlaceActor(
					actor,
					boundary->m_name,
					boundary->src,
					boundary->m_srcScale,
					boundary->m_dest,
					boundary->m_destScale
				) != SUCCESS) {
				CharacterManager()->ReleaseActor(m_extras[i].roi);
				m_extras[i].roi = NULL;
				MxTrace("AnimMan::AddExtra: rejected (PlaceActor failed)\n");
				continue;
			}

			MxS32 vehicleId = g_characters[m_lastExtraCharacterId].m_vehicleId;
			if (vehicleId >= 0) {
				g_vehicles[vehicleId].m_available =
					rand() % 100 < g_characters[m_lastExtraCharacterId].m_vehicleProbability;
			}

			if (CreateExtraActorAnimation(
					world,
					actor,
					CharacterManager()->GetMood(m_extras[i].roi),
					m_lastExtraCharacterId
				)) {
				m_extras[i].m_hasVehicle = TRUE;
				g_vehicles[vehicleId].m_inUse = TRUE;
			}
			else {
				m_extras[i].m_hasVehicle = FALSE;
			}

			float speed;
			if (m_extras[i].m_hasVehicle) {
				speed = ((float) (rand() * 1.5) / RAND_MAX) + 0.9;
			}
			else {
				speed = ((float) (rand() * 1.4) / RAND_MAX) + 0.6;
			}

			actor->SetWorldSpeed(speed);

			m_extras[i].m_characterId = m_lastExtraCharacterId;
			g_characters[m_lastExtraCharacterId].m_inExtras = TRUE;
			m_extras[i].m_spawnTime = Timer()->GetTime();
			m_extras[i].m_speed = -1;
			m_extras[i].m_unk0x0d = FALSE;
			m_extraCount++;
			return;
		}
	}
}

DECOMP_PAD_CALLS(LegoanimationmanagerSpawnExtraActor, 4, 0)

// FUNCTION: LEGO1 0x10062e20
// FUNCTION: BETA10 0x100444cb
MxBool LegoAnimationManager::SpawnExtraActor(LegoROI* p_roi, LegoAnimPresenter* p_presenter)
{
	LegoWorld* world = CurrentWorld();

	if (world == NULL || m_suspended || !m_extrasEnabled) {
		return FALSE;
	}

	MxBool inExtras = FALSE;
	const char* name = p_roi->GetName();

	LegoExtraActor* actor = CharacterManager()->GetExtraActor(name);
	if (actor != NULL) {
		MxS32 characterId = -1;
		MxS32 i;

		for (i = 0; i < sizeOfArray(g_characters); i++) {
			if (!strcmpi(name, g_characters[i].m_name)) {
				characterId = i;
				break;
			}
		}

		if (characterId == -1) {
			return FALSE;
		}

		if (!g_characters[characterId].m_inExtras) {
			for (i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
				if (m_extras[i].roi == NULL) {
					m_extras[i].roi = p_roi;
					break;
				}
			}

			if (i == (MxS32) sizeOfArray(m_extras)) {
				return FALSE;
			}
		}
		else {
			inExtras = TRUE;

			for (i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
				if (m_extras[i].roi == p_roi) {
					break;
				}
			}

			if (i == (MxS32) sizeOfArray(m_extras)) {
				return FALSE;
			}
		}

		if (g_characters[characterId].m_available) {
			m_extraCount--;

			if (actor->GetBoundary() == NULL) {
				g_characters[characterId].m_available = FALSE;

				if (g_characters[characterId].m_speedUpdateDelay < 0) {
					g_characters[characterId].m_speedUpdateDelay = 0;
				}

				if (g_characters[characterId].m_unk0x10 < 0) {
					g_characters[characterId].m_unk0x10 = 0;
				}

				m_extras[i].roi = NULL;
				g_characters[characterId].m_available = FALSE;
				g_characters[characterId].m_inExtras = FALSE;
				return FALSE;
			}

			CharacterManager()->ReleaseActor(p_roi);
		}
		else {
			if (inExtras) {
				return FALSE;
			}
		}

		if (GameState()->GetCurrentAct() != LegoGameState::e_act1 && !strcmp(name, "brickstr")) {
			return FALSE;
		}

		MxBool local24 = inExtras && g_characters[characterId].m_available &&
						 (g_characters[characterId].m_speedUpdateDelay < 0 || g_characters[characterId].m_unk0x10 < 0);

		MxResult result = 1; // Not a valid MxResult value

		if (!local24) {
			MxU8 pathWalkingMode;

			switch (rand() % 3) {
			case 0:
				pathWalkingMode = 1;
				break;
			case 1:
				pathWalkingMode = 2;
				break;
			case 2:
				pathWalkingMode = 0;
				break;
			}

			actor->SetPathWalkingMode(pathWalkingMode);

			Mx3DPointFloat position;
			Mx3DPointFloat direction;

			position = p_roi->GetWorldPosition();
			direction = p_roi->GetWorldDirection();

			direction *= -1.0f;
			m_extras[i].m_speed = -1.0f;

			if (inExtras) {
				actor->ClearMaps();
			}

			if (CreateExtraActorAnimation(world, actor, CharacterManager()->GetMood(p_roi), characterId)) {
				m_extras[i].m_hasVehicle = TRUE;
			}
			else {
				m_extras[i].m_hasVehicle = FALSE;
			}

			result = world->PlaceActor(actor, p_presenter, position, direction);
		}

		if (result != SUCCESS && g_characters[characterId].m_available) {
			result = world->PlaceActor(actor);
		}

		g_characters[characterId].m_available = FALSE;

		if (result != SUCCESS) {
			m_extras[i].roi = NULL;
			g_characters[characterId].m_inExtras = FALSE;
		}
		else {
			m_extras[i].m_characterId = characterId;
			m_extras[i].m_spawnTime = Timer()->GetTime();
			m_extras[i].m_active = TRUE;
			m_extras[i].m_unk0x0d = FALSE;
			g_characters[characterId].m_inExtras = TRUE;
			actor->SetWorldSpeed(0.0f);
			m_extraCount++;
			return TRUE;
		}
	}

	return FALSE;
}

DECOMP_PAD(LegoanimationmanagerProcessExtraROIs, 0, 0, 8)

// FUNCTION: LEGO1 0x10063270
// FUNCTION: BETA10 0x10044b9a
void LegoAnimationManager::ProcessExtraROIs(LegoROIList* p_list, LegoAnimPresenter* p_presenter)
{
	if (p_list != NULL) {
		LegoWorld* world = CurrentWorld();
		LegoROI* roi;
		MxU32 i;

		for (i = 0; i < sizeOfArray(g_vehicles); i++) {
			roi = Lego()->FindROI(g_vehicles[i].m_name);

			if (roi != NULL) {
				if (!g_vehicles[i].m_inUse && roi->GetVisibility()) {
					g_vehicles[i].m_available = TRUE;
				}
				else {
					g_vehicles[i].m_available = FALSE;
				}
			}
		}

		LegoROIListCursor cursor(p_list);

		while (cursor.Next(roi)) {
			if (roi->GetVisibility() && SpawnExtraActor(roi, p_presenter)) {
				cursor.Detach();
				ReleaseActorROI(roi);
			}
			else {
				LegoExtraActor* actor = CharacterManager()->GetExtraActor(roi->GetName());

				if (actor != NULL) {
					for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
						if (m_extras[i].roi == roi) {
							if (actor->GetController() != NULL) {
								actor->GetController()->RemoveActor(actor);
								actor->SetController(NULL);
							}

							if (m_extras[i].m_hasVehicle) {
								m_extras[i].m_hasVehicle = FALSE;

								MxS32 vehicleId = g_characters[m_extras[i].m_characterId].m_vehicleId;
								if (vehicleId >= 0) {
									g_vehicles[vehicleId].m_inUse = FALSE;

									LegoROI* roi = Lego()->FindROI(g_vehicles[vehicleId].m_name);
									if (roi != NULL) {
										roi->SetVisibility(FALSE);
									}
								}
							}

							m_extras[i].roi = NULL;
							g_characters[m_extras[i].m_characterId].m_inExtras = FALSE;
							g_characters[m_extras[i].m_characterId].m_available = FALSE;
							m_extras[i].m_characterId = -1;
							m_extras[i].m_unk0x0d = FALSE;
							m_extraCount--;
							break;
						}
					}
				}
			}
		}

		ReleaseUnusedActorROIs(p_presenter);

		for (i = 0; i < sizeOfArray(g_vehicles); i++) {
			if (!g_vehicles[i].m_inUse) {
				roi = Lego()->FindROI(g_vehicles[i].m_name);

				if (roi != NULL) {
					roi->SetVisibility(FALSE);
				}
			}
		}
	}
}

// FUNCTION: LEGO1 0x10063780
void LegoAnimationManager::CollectActorROIs(LegoROIList* p_list)
{
	if (p_list != NULL && m_roiList != NULL) {
		LegoROIListCursor cursor(p_list);
		LegoROI* roi;

		while (cursor.Next(roi)) {
			const char* name = roi->GetName();

			if (CharacterManager()->IsActor(name)) {
				m_roiList->Append(roi);
				cursor.Detach();
			}
		}
	}
}

// FUNCTION: LEGO1 0x10063950
void LegoAnimationManager::ReleaseActorROI(LegoROI* p_roi)
{
	if (m_roiList != NULL) {
		LegoROIListCursor cursor(m_roiList);

		if (cursor.Find(p_roi)) {
			CharacterManager()->ReleaseActor(p_roi);
			cursor.Detach();
		}
	}
}

// FUNCTION: LEGO1 0x10063aa0
void LegoAnimationManager::ReleaseAllActorROIs()
{
	LegoROIListCursor cursor(m_roiList);
	LegoROI* roi;

	while (cursor.Next(roi)) {
		CharacterManager()->ReleaseActor(roi);
	}
}

// FUNCTION: LEGO1 0x10063b90
// FUNCTION: BETA10 0x10044d46
MxBool LegoAnimationManager::CreateExtraActorAnimation(
	LegoWorld* p_world,
	LegoExtraActor* p_actor,
	MxU8 p_mood,
	MxU32 p_characterId
)
{
	const char** cycles = g_cycles[g_characters[p_characterId].m_cycleIndex];
	assert(cycles);
	const char* vehicleWC;
	LegoLocomotionAnimPresenter* presenter;

	if (g_characters[p_characterId].m_vehicleId >= 0 &&
		g_vehicles[g_characters[p_characterId].m_vehicleId].m_available && (vehicleWC = cycles[10]) != NULL) {
		presenter = (LegoLocomotionAnimPresenter*) p_world->Find("LegoAnimPresenter", vehicleWC);

		if (presenter != NULL) {
			presenter->CreateROIAndBuildMap(p_actor, 1.7f);
		}

		g_vehicles[g_characters[p_characterId].m_vehicleId].m_available = FALSE;
		g_vehicles[g_characters[p_characterId].m_vehicleId].m_inUse = TRUE;
		return TRUE;
	}

	vehicleWC = cycles[p_mood];
	if (vehicleWC != NULL) {
		presenter = (LegoLocomotionAnimPresenter*) p_world->Find("LegoAnimPresenter", vehicleWC);

		if (presenter != NULL) {
			presenter->CreateROIAndBuildMap(p_actor, 0.7f);
		}
	}

	if (p_mood >= 2) {
		p_mood--;
	}

	vehicleWC = cycles[p_mood + 4];
	if (vehicleWC != NULL) {
		presenter = (LegoLocomotionAnimPresenter*) p_world->Find("LegoAnimPresenter", vehicleWC);

		if (presenter != NULL) {
			presenter->CreateROIAndBuildMap(p_actor, 4.0f);
		}
	}

	if (p_mood >= 1) {
		p_mood--;
	}

	vehicleWC = cycles[p_mood + 7];
	if (vehicleWC != NULL) {
		presenter = (LegoLocomotionAnimPresenter*) p_world->Find("LegoAnimPresenter", vehicleWC);

		if (presenter != NULL) {
			presenter->CreateROIAndBuildMap(p_actor, 0.0f);
		}
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10063d10
// FUNCTION: BETA10 0x10045034
void LegoAnimationManager::UpdateExtras()
{
	LegoWorld* world = CurrentWorld();

	if (world == NULL) {
		return;
	}

	MxLong time = Timer()->GetTime();

	for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		LegoROI* roi = m_extras[i].roi;

		if (roi != NULL) {
			if (m_extras[i].m_active && g_characters[m_extras[i].m_characterId].m_speedUpdateDelay >= 0 &&
				g_characters[m_extras[i].m_characterId].m_speedUpdateDelay < time - m_extras[i].m_spawnTime) {

				m_extras[i].m_active = FALSE;

				const char* name = roi->GetName();
				LegoExtraActor* actor = CharacterManager()->GetExtraActor(name);
				if (actor != NULL) {
					float speed = m_extras[i].m_speed;

					if (speed < 0.0f) {
						if (m_extras[i].m_hasVehicle) {
							speed = ((float) (rand() * 1.5) / RAND_MAX) + 0.9;
						}
						else {
							speed = ((float) (rand() * 1.4) / RAND_MAX) + 0.6;
						}
					}

					actor->SetWorldSpeed(speed);
				}
			}
			else {
				LegoExtraActor* actor = CharacterManager()->GetExtraActor(roi->GetName());
				if (actor != NULL) {
					actor->Restart();
				}
			}
		}
	}
}

// FUNCTION: LEGO1 0x10063e40
void LegoAnimationManager::ReleaseUnusedActorROIs(LegoAnimPresenter* p_presenter)
{
	if (m_roiList != NULL) {
		LegoROIListCursor cursor(m_roiList);
		LegoROI* roi;

		while (cursor.Next(roi)) {
			if (!SpawnExtraActor(roi, p_presenter)) {
				CharacterManager()->ReleaseActor(roi);
			}

			cursor.Detach();
		}
	}
}

// FUNCTION: LEGO1 0x10063fb0
// FUNCTION: BETA10 0x100452a7
MxBool LegoAnimationManager::IsLocationOutsideView(LegoLocation::Boundary& p_hl, LegoWorld* p_world)
{
	if (p_hl.m_name != NULL) {
		Mx3DPointFloat vec;
		LegoPathBoundary* boundary = p_world->FindPathBoundary(p_hl.m_name);
		assert(boundary);
		assert(p_hl.src < boundary->GetNumEdges());

		LegoOrientedEdge* pSrcE = (LegoOrientedEdge*) boundary->GetEdges()[p_hl.src];
		assert(pSrcE);
		return IsEdgePointOutsideView(boundary, pSrcE, p_hl.m_srcScale);
	}

	return FALSE;
}

DECOMP_PAD(LegoanimationmanagerIsEdgePointOutsideView, 0, 0, 3)

// FUNCTION: LEGO1 0x10064010
// FUNCTION: BETA10 0x100453a5
MxBool LegoAnimationManager::IsEdgePointOutsideView(
	LegoPathBoundary* p_boundary,
	LegoOrientedEdge* p_edge,
	float p_destScale
)
{
	Mx3DPointFloat p1;
	Vector3* v1 = p_edge->CWVertex(*p_boundary);
	Vector3* v2 = p_edge->CCWVertex(*p_boundary);

	assert(v1 && v2);

	p1 = *v2;
	p1 -= *v1;
	p1 *= p_destScale;
	p1 += *v1;

	BoundingBox boundingBox;
	Mx3DPointFloat vec(1.0f, 1.0f, 1.0f);

	boundingBox.Min() = p1;
	boundingBox.Min() -= vec;
	boundingBox.Max() = p1;
	boundingBox.Max() += vec;

	if (GetViewManager()->IsBoundingBoxInFrustum(boundingBox) == FALSE) {
		return TRUE;
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10064120
// FUNCTION: BETA10 0x100454f5
MxBool LegoAnimationManager::FindHiddenEdgePair(LegoLocation::Boundary* p_boundary, MxBool p_bool1, MxBool p_bool2)
{
	MxU32 local2c = 12;
	float destScale = ((rand() * 0.5) / RAND_MAX) + 0.25;
	LegoPathActor* actor = UserActor();

	if (actor == NULL) {
		return FALSE;
	}

	LegoPathBoundary* boundary = actor->GetBoundary();

	if (boundary == NULL) {
		return FALSE;
	}

	Mx3DPointFloat direction = actor->GetWorldDirection();
	float local4c = 0.0f;
	LegoOrientedEdge* local50 = NULL;
	LegoS32 numEdges = boundary->GetNumEdges();
	Mx3DPointFloat vec;
	LegoOrientedEdge* e;
	MxS32 i;

	for (i = 0; i < numEdges; i++) {
		e = (LegoOrientedEdge*) boundary->GetEdges()[i];
		assert(e);
		e->GetFaceNormal(*boundary, vec);
		float dot = vec.Dot(direction, vec);

		if (dot > local4c) {
			local4c = dot;
			local50 = e;
		}
	}

	e = local50;
	do {
		e = (LegoOrientedEdge*) e->GetCounterclockwiseEdge(*boundary);
	} while (!e->GetMask0x03() && e != local50);

	if (e == local50) {
		return FALSE;
	}

	LegoOrientedEdge* local34 = e;
	LegoOrientedEdge* local8 = local50;

	while (local2c--) {
		if (local34 != NULL) {
			if (local34->BETA_1004a830(*boundary, LegoWEGEdge::c_bit1) &&
				IsEdgePointOutsideView(boundary, local34, destScale) &&
				(!p_bool2 || IsEdgePointOutsideView(boundary, local8, destScale))) {
				p_boundary->m_srcScale = p_boundary->m_destScale = destScale;
				p_boundary->m_name = boundary->GetName();
				numEdges = boundary->GetNumEdges();

				for (i = 0; i < numEdges; i++) {
					LegoOrientedEdge* e = (LegoOrientedEdge*) boundary->GetEdges()[i];

					if (local34 == e) {
						p_boundary->src = i;
					}
					else if (local8 == e) {
						p_boundary->m_dest = i;
					}
				}

				return TRUE;
			}

			local8 = local34;
			boundary = (LegoPathBoundary*) local34->OtherFace(boundary);
			local50 = local34;

			do {
				if (p_bool1) {
					local34 = (LegoOrientedEdge*) local34->GetCounterclockwiseEdge(*boundary);
				}
				else {
					local34 = (LegoOrientedEdge*) local34->GetClockwiseEdge(*boundary);
				}
			} while (!local34->GetMask0x03() && local50 != local34);

			if (local50 == local34) {
				return FALSE;
			}
		}
	}

	return FALSE;
}

DECOMP_PAD_CALLS(LegoanimationmanagerPlaceExtraActor, 2, 2)

// FUNCTION: LEGO1 0x10064380
// FUNCTION: BETA10 0x1004583a
MxResult LegoAnimationManager::PlaceExtraActor(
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
)
{
	LegoWorld* world = CurrentWorld();
	assert(world);

	MxS32 extraIndex = -1;
	LegoExtraActor* actor = NULL;
	MxS32 i;

	for (i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		LegoROI* roi = m_extras[i].roi;

		if (roi == NULL && extraIndex == -1) {
			extraIndex = i;
		}

		if (roi != NULL && !strcmpi(roi->GetName(), p_name)) {
			actor = CharacterManager()->GetExtraActor(p_name);

			if (actor != NULL && actor->GetController() != NULL) {
				actor->GetController()->RemoveActor(actor);
				actor->SetController(NULL);
				actor->ClearMaps();
			}

			break;
		}
	}

	if (actor == NULL && extraIndex != -1) {
		i = extraIndex;

		MxS32 characterId;
		for (characterId = 0; characterId < sizeOfArray(g_characters); characterId++) {
			if (!strcmpi(g_characters[characterId].m_name, p_name)) {
				break;
			}
		}

		if (characterId > sizeOfArray(g_characters)) {
			return FAILURE;
		}

		m_extras[extraIndex].roi = CharacterManager()->GetActorROI(p_name, TRUE);
		m_extras[extraIndex].m_characterId = characterId;
		m_extras[extraIndex].m_speed = p_speed;

		actor = CharacterManager()->GetExtraActor(p_name);
		m_extraCount++;
	}

	if (actor != NULL) {
		MxU8 pathWalkingMode = rand() % 2 != 0 ? 1 : 2;
		actor->SetPathWalkingMode(pathWalkingMode);
		actor->SetWorldSpeed(0.0f);

		if (world->PlaceActor(actor, p_boundaryName, p_src, p_srcScale, p_dest, p_destScale) != SUCCESS) {
			CharacterManager()->ReleaseActor(m_extras[i].roi);
			m_extras[i].roi = NULL;
			m_extraCount--;
			return FAILURE;
		}

		MxS32 characterId = m_extras[i].m_characterId;
		const char** cycles = g_cycles[g_characters[characterId].m_cycleIndex];

		LegoLocomotionAnimPresenter* presenter =
			(LegoLocomotionAnimPresenter*) world->Find("LegoAnimPresenter", cycles[p_undIdx1]);
		if (presenter != NULL) {
			presenter->CreateROIAndBuildMap(actor, 0.0f);
		}

		presenter = (LegoLocomotionAnimPresenter*) world->Find("LegoAnimPresenter", cycles[p_undIdx2]);
		if (presenter != NULL) {
			presenter->CreateROIAndBuildMap(actor, 4.0f);
		}

		m_extras[i].m_spawnTime = Timer()->GetTime();
		m_extras[i].m_active = TRUE;
		m_extras[i].m_speed = p_speed;

		g_characters[characterId].m_speedUpdateDelay = p_speedUpdateDelay;
		g_characters[characterId].m_unk0x10 = p_unk0x10;
		g_characters[characterId].m_inExtras = TRUE;
		return SUCCESS;
	}

	return FAILURE;
}

// FUNCTION: LEGO1 0x10064670
MxResult LegoAnimationManager::SpawnBrickster(Vector3* p_position)
{
	MxBool success = FALSE;

	if (p_position != NULL) {
		Mx3DPointFloat vec(98.875f, 0.0f, -46.1564f);
		vec -= *p_position;

		if (vec.LenSquared() < 800.0f) {
			success = TRUE;
		}
	}
	else {
		success = TRUE;
	}

	if (success) {
		return PlaceExtraActor("brickstr", "EDG02_95", 1, 0.5f, 3, 0.5f, rand() % 3 + 14, -1, rand() % 3, -1, 0.5f);
	}

	return FAILURE;
}

// FUNCTION: LEGO1 0x10064740
MxResult LegoAnimationManager::SpawnMamaPapa(Vector3* p_position)
{
	MxBool success = FALSE;

	if (p_position != NULL) {
		Mx3DPointFloat vec(-21.375f, 0.0f, -41.75f);
		vec -= *p_position;

		if (vec.LenSquared() < 1000.0f) {
			success = TRUE;
		}
	}
	else {
		success = TRUE;
	}

	if (success) {
		if (GameState()->GetActorId() != LegoActor::e_mama) {
			PlaceExtraActor("mama", "USR00_47", 1, 0.43f, 3, 0.84f, rand() % 3 + 13, -1, rand() % 3, -1, 0.7f);
		}

		if (GameState()->GetActorId() != LegoActor::e_papa) {
			PlaceExtraActor("papa", "USR00_193", 3, 0.55f, 1, 0.4f, rand() % 3 + 13, -1, rand() % 3, -1, 0.9f);
		}

		return SUCCESS;
	}

	return FAILURE;
}

DECOMP_PAD(LegoanimationmanagerSetCharacterTimeout, 0, 4, 2)

// FUNCTION: LEGO1 0x10064880
// FUNCTION: BETA10 0x10045d02
MxResult LegoAnimationManager::SetCharacterTimeout(const char* p_name, MxS32 p_speedUpdateDelay, MxS32 p_unk0x10)
{
	for (MxS32 i = 0; i < (MxS32) sizeOfArray(m_extras); i++) {
		LegoROI* roi = m_extras[i].roi;

		if (roi != NULL) {
			if (!strcmpi(roi->GetName(), p_name)) {
				g_characters[m_extras[i].m_characterId].m_speedUpdateDelay = p_speedUpdateDelay;
				g_characters[m_extras[i].m_characterId].m_unk0x10 = p_unk0x10;
				return SUCCESS;
			}
		}
	}

	return FAILURE;
}

DECOMP_PAD(LegoanimationmanagerStartCameraTransition, 0, 1, 1)

// FUNCTION: LEGO1 0x100648f0
// FUNCTION: BETA10 0x10045daf
void LegoAnimationManager::StartCameraTransition(LegoTranInfo* p_tranInfo, MxLong p_time)
{
	if (
#ifndef BETA10
		m_animationsActive &&
#endif
			p_tranInfo->m_hasUserActor) {
		p_tranInfo->m_flags |= LegoTranInfo::c_bit1;
		m_transitionActive = TRUE;
		m_transitionInfo = p_tranInfo;
		m_transitionStartTime = p_time;
		m_transitionEndTime = p_time + 1000;

		ViewROI* viewROI = VideoManager()->GetViewROI();
		m_transitionStartMatrix = viewROI->GetLocal2World();
		p_tranInfo->m_viewMatrix = m_transitionStartMatrix;

		LegoPathActor* actor = UserActor();
		if (actor != NULL) {
			actor->SetActorState(LegoPathActor::c_disabled);
			actor->SetWorldSpeed(0.0f);
		}

		const LegoLocation* location = NavController()->GetLocation(p_tranInfo->m_location);
		if (location != NULL) {
			CalcLocalTransform(location->m_position, location->m_direction, location->m_up, m_transitionEndMatrix);
			m_transitionQuaternion.SetStartEnd(m_transitionStartMatrix, m_transitionEndMatrix);
#ifndef BETA10
			m_transitionQuaternion.NormalizeDirection();
		}
		else {
			p_tranInfo->m_flags &= ~LegoTranInfo::c_bit1;
			m_transitionActive = FALSE;
#endif
		}

		Mx3DPointFloat vec;
		vec.Clear();
		viewROI->SetWorldVelocity(vec);
	}
}

// FUNCTION: LEGO1 0x10064b50
// FUNCTION: BETA10 0x10045f14
void LegoAnimationManager::UpdateCameraTransition(MxLong p_time)
{
	if (m_transitionActive && m_transitionInfo != NULL) {
		MxMatrix mat;

		if (p_time < 0 || m_transitionEndTime <= p_time) {
			m_transitionActive = FALSE;
			m_transitionInfo->m_flags &= ~LegoTranInfo::c_bit1;
			m_transitionInfo = NULL;
			mat = m_transitionEndMatrix;
		}
		else {
			float und =
				(float) (p_time - m_transitionStartTime) / (float) (m_transitionEndTime - m_transitionStartTime);

			float dx, dy, dz;
			dx = (m_transitionEndMatrix[3][0] - m_transitionStartMatrix[3][0]) * und;
			dy = (m_transitionEndMatrix[3][1] - m_transitionStartMatrix[3][1]) * und;
			dz = (m_transitionEndMatrix[3][2] - m_transitionStartMatrix[3][2]) * und;

			m_transitionQuaternion.InterpolateToMatrix(mat, (float) (p_time - m_transitionStartTime) / 1000.0f);

			mat[3][0] = m_transitionStartMatrix[3][0] + dx;
			mat[3][1] = m_transitionStartMatrix[3][1] + dy;
			mat[3][2] = m_transitionStartMatrix[3][2] + dz;
			mat[3][3] = 1.0f;
		}

		LegoROI* viewROI = VideoManager()->GetViewROI();

		viewROI->WrappedSetLocal2WorldWithWorldDataUpdate(mat);
		VideoManager()->Get3DManager()->Moved(*viewROI);
		SoundManager()->UpdateListener(
			viewROI->GetWorldPosition(),
			viewROI->GetWorldDirection(),
			viewROI->GetWorldUp(),
			viewROI->GetWorldVelocity()
		);
	}
}

// FUNCTION: LEGO1 0x10064ee0
// FUNCTION: BETA10 0x100461a3
MxBool LegoAnimationManager::IsAnimationDone(MxU32 p_objectId)
{
	if (m_tranInfoList != NULL) {
		LegoTranInfoListCursor cursor(m_tranInfoList);
		LegoTranInfo* tranInfo;

		while (cursor.Next(tranInfo)) {
			if (tranInfo->m_animInfo->m_objectId == p_objectId) {
				if (tranInfo->m_presenter) {
					return tranInfo->m_presenter->IsStageComplete();
				}
				else {
					return FALSE;
				}
			}
		}
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x10064ff0
// FUNCTION: BETA10 0x10046227
AnimState::AnimState()
{
	m_numAnims = 0;
	m_animSaveInfo = NULL;
	m_numCams = 0;
	m_camAnimFired = NULL;
}

DECOMP_PAD(LegoanimationmanagerDestroyAnimState, 0, 1, 4)

// FUNCTION: LEGO1 0x10065150
// FUNCTION: BETA10 0x100462be
AnimState::~AnimState()
{
	delete[] m_animSaveInfo;
	delete[] m_camAnimFired;
}

// FUNCTION: LEGO1 0x100651d0
// FUNCTION: BETA10 0x1004635c
void AnimState::CopyToAnims(MxU32 p_numAnims, AnimInfo* p_anims, MxU32& p_outExtraCharacterId)
{
	if (m_animSaveInfo != NULL) {
		assert(p_numAnims == m_numAnims);

		MxS32 i;
		for (i = 0; i < m_numAnims; i++) {
			p_anims[i].m_playCount = m_animSaveInfo[i];
		}

		p_outExtraCharacterId = m_extraCharacterId;
		assert(m_camAnimFired && (m_numCams == LegoNavController::GetNumCameras()));

		for (i = 0; i < m_numCams; i++) {
			LegoLocation* location = LegoNavController::GetLocation(i);
			if (location != NULL) {
				location->m_unk0x5c = m_camAnimFired[i];
			}
		}
	}
}

// FUNCTION: LEGO1 0x10065240
// FUNCTION: BETA10 0x1004648a
void AnimState::InitFromAnims(MxU32 p_numAnims, AnimInfo* p_anims, MxU32 p_extraCharacterId)
{
	if (m_animSaveInfo == NULL) {
		m_numAnims = p_numAnims;
		m_animSaveInfo = new MxU16[p_numAnims];
		assert(m_animSaveInfo);
		m_numCams = LegoNavController::GetNumCameras();
		m_camAnimFired = new MxBool[m_numCams];
		assert(m_camAnimFired);
	}

	assert((p_numAnims == m_numAnims) && (m_numCams == LegoNavController::GetNumCameras()));

	m_extraCharacterId = p_extraCharacterId;

	MxS32 i;
	for (i = 0; i < m_numAnims; i++) {
		m_animSaveInfo[i] = p_anims[i].m_playCount;
	}

	for (i = 0; i < m_numCams; i++) {
		LegoLocation* location = LegoNavController::GetLocation(i);
		if (location != NULL) {
			m_camAnimFired[i] = location->m_unk0x5c;
		}
	}
}

// FUNCTION: LEGO1 0x100652d0
// FUNCTION: BETA10 0x10046621
MxResult AnimState::Serialize(LegoStorage* p_storage)
{
	MxResult result = LegoState::Serialize(p_storage);

	if (result == SUCCESS) {
		if (p_storage->IsReadMode()) {
			MxS32 i;

			p_storage->ReadU32(m_extraCharacterId);

			if (m_animSaveInfo) {
				delete[] m_animSaveInfo;
			}

			p_storage->ReadU32(m_numAnims);

#ifndef BETA10
			if (m_numAnims != 0) {
				m_animSaveInfo = new MxU16[m_numAnims];
			}
			else {
				m_animSaveInfo = NULL;
			}
#else
			m_animSaveInfo = new MxU16[m_numAnims];
#endif

			for (i = 0; i < m_numAnims; i++) {
				p_storage->ReadU16(m_animSaveInfo[i]);
			}

			// Note that here we read first and then free memory in contrast to above
			p_storage->ReadU32(m_numCams);

#ifndef BETA10
			if (m_camAnimFired) {
				delete[] m_camAnimFired;
			}

			if (m_numCams != 0) {
				m_camAnimFired = new MxBool[m_numCams];
			}
			else {
				m_camAnimFired = NULL;
			}
#else
			m_camAnimFired = new MxBool[m_numCams];
#endif

			for (i = 0; i < m_numCams; i++) {
				p_storage->ReadU8(m_camAnimFired[i]);
			}
		}
		else if (p_storage->IsWriteMode()) {
			MxS32 i;

			p_storage->WriteU32(m_extraCharacterId);
			p_storage->WriteU32(m_numAnims);

			for (i = 0; i < m_numAnims; i++) {
				p_storage->WriteU16(m_animSaveInfo[i]);
			}

			p_storage->WriteU32(m_numCams);
			for (i = 0; i < m_numCams; i++) {
				p_storage->WriteU8(m_camAnimFired[i]);
			}
		}
	}

	return result;
}

// FUNCTION: LEGO1 0x100654f0
MxBool AnimState::Reset()
{
	if (m_animSaveInfo != NULL) {
		m_extraCharacterId = 0;

		for (MxS32 i = 0; i < m_numAnims; i++) {
			m_animSaveInfo[i] = 0;
		}

		for (MxS32 j = 0; j < m_numCams; j++) {
			if (LegoNavController::GetLocation(j) != NULL) {
				m_camAnimFired[j] = 0;
			}
		}

		return TRUE;
	}

	return FALSE;
}

DECOMP_PAD(LegoanimationmanagerEnd, 5, 4, 5)
