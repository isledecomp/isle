#ifndef LEGOCHARACTERMANAGER_H
#define LEGOCHARACTERMANAGER_H

#include "decomp.h"
#include "mxstl/stlcompat.h"
#include "mxtypes.h"
#include "mxvariable.h"
#include "roi/legoroi.h"

class LegoActor;
class LegoExtraActor;
class LegoStorage;
class LegoROI;

#pragma warning(disable : 4237)

struct LegoCharacterComparator {
	MxBool operator()(const char* p_a, const char* p_b) const { return strcmpi(p_a, p_b) < 0; }
};

// SIZE 0x08
struct LegoCharacter {
	// FUNCTION: BETA10 0x10079c40
	LegoCharacter(LegoROI* p_roi)
	{
		m_roi = p_roi;
		m_refCount = 1;
	}

	~LegoCharacter() { delete m_roi; }

	// FUNCTION: BETA10 0x10079c80
	void AddRef() { m_refCount++; }

	// FUNCTION: BETA10 0x1007acf0
	MxU32 RemoveRef()
	{
		if (m_refCount != 0) {
			m_refCount--;
		}

		return m_refCount;
	}

	LegoROI* m_roi;   // 0x00
	MxU32 m_refCount; // 0x04
};

// SYNTHETIC: BETA10 0x10079a20
// LegoCharacter::`scalar deleting destructor'

struct LegoActorInfo;

typedef map<char*, LegoCharacter*, LegoCharacterComparator> LegoCharacterMap;

// VTABLE: LEGO1 0x100da878
// VTABLE: BETA10 0x101bc028
// SIZE 0x24
class CustomizeAnimFileVariable : public MxVariable {
public:
	CustomizeAnimFileVariable(const char* p_key);

	void SetValue(const char* p_value) override; // vtable+0x04
};

// SIZE 0x08
class LegoCharacterManager {
public:
	LegoCharacterManager();
	~LegoCharacterManager();

	MxResult Write(LegoStorage* p_storage);
	MxResult Read(LegoStorage* p_storage);
	const char* GetActorName(MxS32 p_index);
	MxU32 GetNumActors();
	LegoROI* GetActorROI(const char* p_name, MxBool p_createEntity);

	void Init();
	static void SetCustomizeAnimFile(const char* p_value);
	static MxBool IsActor(const char* p_name);

	void ReleaseAllActors();
	MxBool Exists(const char* p_name);
	MxU32 GetRefCount(LegoROI* p_roi);
	void ReleaseActor(const char* p_name);
	void ReleaseActor(LegoROI* p_roi);
	void ReleaseAutoROI(LegoROI* p_roi);
	MxBool SetHeadTexture(LegoROI* p_roi, LegoTextureInfo* p_texture);
	LegoExtraActor* GetExtraActor(const char* p_name);
	LegoActorInfo* GetActorInfo(const char* p_name);
	LegoActorInfo* GetActorInfo(LegoROI* p_roi);
	MxBool ResetColors(LegoROI* p_roi);
	MxBool SwitchColor(LegoROI* p_roi, LegoROI* p_targetROI);
	MxBool SwitchVariant(LegoROI* p_roi);
	MxBool SwitchSound(LegoROI* p_roi);
	MxBool SwitchMove(LegoROI* p_roi);
	MxBool SwitchMood(LegoROI* p_roi);
	MxU32 GetAnimationId(LegoROI* p_roi);
	MxU32 GetSoundId(LegoROI* p_roi, MxBool p_basedOnMood);
	MxU8 GetMood(LegoROI* p_roi);
	LegoROI* CreateAutoROI(const char* p_name, const char* p_lodName, MxBool p_createEntity);
	MxResult UpdateBoundingSphereAndBox(LegoROI* p_roi);
	LegoROI* FUN_10085a80(const char* p_name, const char* p_lodName, MxBool p_createEntity);

	// FUNCTION: BETA10 0x1007ff80
	static const char* GetCustomizeAnimFile() { return g_customizeAnimFile; }

private:
	LegoROI* CreateActorROI(const char* p_key);
	void RemoveROI(LegoROI* p_roi);
	LegoROI* FindChildROI(LegoROI* p_roi, const char* p_name);

	static char* g_customizeAnimFile;
	static MxU32 g_maxMove;
	static MxU32 g_maxSound;

	LegoCharacterMap* m_characters;                 // 0x00
	CustomizeAnimFileVariable* m_customizeAnimFile; // 0x04
};

// SYNTHETIC: BETA10 0x1008f970
// LegoCharacterManager::`scalar deleting destructor'

// clang-format off
// TEMPLATE: LEGO1 0x1001a690 SYMBOL
// ?_Buynode@?$list@PAVROI@@V?$allocator@PAVROI@@@@@@IAEPAU_Node@1@PAU21@0@Z

// TEMPLATE: LEGO1 0x10035790
// ?_Construct@@YAXPAPAVROI@@ABQAV1@@Z

// TEMPLATE: LEGO1 0x10082b90 SYMBOL
// ??1?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@QAE@XZ

// TEMPLATE: LEGO1 0x10082c60 SYMBOL
// ?_Inc@iterator@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@QAEXXZ

// TEMPLATE: LEGO1 0x10082ca0 SYMBOL
// ?erase@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@QAE?AViterator@1@V21@@Z

// TEMPLATE: LEGO1 0x100830f0 SYMBOL
// ?_Erase@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@IAEXPAU_Node@1@@Z

// TEMPLATE: LEGO1 0x10083130 SYMBOL
// ??1?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@QAE@XZ

// TEMPLATE: LEGO1 0x10083840 SYMBOL
// ?_Dec@iterator@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@QAEXXZ

// TEMPLATE: LEGO1 0x10083890 SYMBOL
// ?_Insert@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@IAE?AViterator@1@PAU_Node@1@0ABU?$pair@QADPAULego

// TEMPLATE: LEGO1 0x10085500 SYMBOL
// ?insert@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@QAE?AU?$pair@Viterator@?$_Tree@PADU?$pair@QADPAULe

// TEMPLATE: LEGO1 0x10085790 SYMBOL
// ?_Buynode@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@IAEPAU_Node@1@PAU21@W4_Redbl@1@@Z

// TEMPLATE: LEGO1 0x100857b0 SYMBOL
// ?_Lrotate@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@IAEXPAU_Node@1@@Z

// TEMPLATE: LEGO1 0x10085810 SYMBOL
// ?_Rrotate@?$_Tree@PADU?$pair@QADPAULegoCharacter@@@@U_Kfn@?$map@PADPAULegoCharacter@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@ULegoCharacterComparator@@V?$allocator@PAULegoCharacter@@@@@@IAEXPAU_Node@1@@Z

// GLOBAL: LEGO1 0x100fc508
// _Tree<char *,pair<char * const,LegoCharacter *>,map<char *,LegoCharacter *,LegoCharacterComparator,allocator<LegoCharacter *>>::_Kfn,LegoCharacterComparator,allocator<LegoCharacter *>>::_Nil
// clang-format on

#endif // LEGOCHARACTERMANAGER_H
