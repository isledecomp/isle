#ifndef MXSTREAMCONTROLLER_H
#define MXSTREAMCONTROLLER_H

#include "decomp.h"
#include "mxatom.h"
#include "mxcore.h"
#include "mxcriticalsection.h"
#include "mxdsobject.h"
#include "mxdssubscriber.h"
#include "mxnextactiondatastart.h"
#include "mxstl/stlcompat.h"

class MxDSAction;
class MxDSStreamingAction;
class MxStreamProvider;

// SIZE 0x0c
class MxNextActionDataStartList : public MxUtilityList<MxNextActionDataStart*> {
public:
	MxNextActionDataStart* Find(MxU32 p_id, MxS16 p_value);
	MxNextActionDataStart* FindAndErase(MxU32 p_id, MxS16 p_value);
};

// VTABLE: LEGO1 0x100dc968
// VTABLE: BETA10 0x101c26c0
// SIZE 0x64
class MxStreamController : public MxCore {
public:
	MxStreamController();
	~MxStreamController() override; // vtable+0x00

	// FUNCTION: LEGO1 0x100c0f10
	// FUNCTION: BETA10 0x10146cf0
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x10102130
		return "MxStreamController";
	}

	// FUNCTION: LEGO1 0x100c0f20
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, MxStreamController::ClassName()) || MxCore::IsA(p_name);
	}

	virtual MxResult Open(const char* p_filename); // vtable+0x14

	// FUNCTION: LEGO1 0x100b9400
	virtual MxResult VTable0x18(undefined4, undefined4) { return FAILURE; } // vtable+0x18

	// FUNCTION: LEGO1 0x100b9410
	virtual MxResult VTable0x1c(undefined4, undefined4) { return FAILURE; } // vtable+0x1c

	virtual MxResult VTable0x20(MxDSAction* p_action); // vtable+0x20
	virtual MxResult VTable0x24(MxDSAction* p_action); // vtable+0x24

	// FUNCTION: LEGO1 0x100b9420
	virtual MxDSStreamingAction* VTable0x28() { return NULL; } // vtable+0x28

	virtual MxResult VTable0x2c(MxDSAction* p_action, MxU32 p_bufferval); // vtable+0x2c
	virtual MxResult VTable0x30(MxDSAction* p_action);                    // vtable+0x30

	void AddSubscriber(MxDSSubscriber* p_subscriber);
	void RemoveSubscriber(MxDSSubscriber* p_subscriber);
	MxResult AddNextActionDataStart(MxDSAction* p_action, MxU32 p_val);
	MxResult AddStreamingAction(MxDSAction* p_action, MxU32 p_offset);
	MxPresenter* GetOriginPresenter(MxDSAction& p_action);
	MxResult SendDoneChunk(MxDSAction* p_action);
	MxBool IsStoped(MxDSObject* p_obj);
	MxResult InsertActionToList54(MxDSAction* p_action);
	MxNextActionDataStart* FindNextActionDataStartFromStreamingAction(MxDSStreamingAction* p_action);

	MxAtomId& GetAtom() { return m_atom; }
	MxStreamProvider* GetProvider() { return m_provider; }
	MxDSObjectList& GetStreamingActions() { return m_streamingActions; }
	MxDSObjectList& GetPendingActions() { return m_pendingActions; }
	MxDSSubscriberList& GetSubscriberList() { return m_subscribers; }

protected:
	MxCriticalSection m_criticalSection;        // 0x08
	MxAtomId m_atom;                            // 0x24
	MxStreamProvider* m_provider;               // 0x28
	undefined4* m_unk0x2c;                      // 0x2c
	MxDSSubscriberList m_subscribers;           // 0x30
	MxDSObjectList m_streamingActions;          // 0x3c
	MxNextActionDataStartList m_nextActionList; // 0x48
	MxDSObjectList m_pendingActions;            // 0x54
	MxDSAction* m_action0x60;                   // 0x60
};

// TEMPLATE: LEGO1 0x100c0d60 SYMBOL
// ??1?$list@PAVMxDSObject@@V?$allocator@PAVMxDSObject@@@@@@QAE@XZ

// TEMPLATE: LEGO1 0x100c0dd0 SYMBOL
// ??1?$list@PAVMxDSSubscriber@@V?$allocator@PAVMxDSSubscriber@@@@@@QAE@XZ

// TEMPLATE: LEGO1 0x100c0e40 SYMBOL
// ?_Buynode@?$list@PAVMxDSSubscriber@@V?$allocator@PAVMxDSSubscriber@@@@@@IAEPAU_Node@1@PAU21@0@Z

// clang-format off
// TEMPLATE: LEGO1 0x100c0e70 SYMBOL
// ??1?$list@PAVMxNextActionDataStart@@V?$allocator@PAVMxNextActionDataStart@@@@@@QAE@XZ
// clang-format on

// TEMPLATE: LEGO1 0x100c0ee0 SYMBOL
// ?_Buynode@?$list@PAVMxNextActionDataStart@@V?$allocator@PAVMxNextActionDataStart@@@@@@IAEPAU_Node@1@PAU21@0@Z

// SYNTHETIC: LEGO1 0x100c0fa0
// MxStreamController::`scalar deleting destructor'

// FUNCTION: LEGO1 0x100c0fc0
// FUNCTION: BETA10 0x1014f830
// MxDSSubscriberList::~MxDSSubscriberList

// FUNCTION: LEGO1 0x100c1010
// FUNCTION: BETA10 0x1014f900
// MxDSObjectList::~MxDSObjectList

// FUNCTION: LEGO1 0x100c1060
// FUNCTION: BETA10 0x1014f9d0
// MxNextActionDataStartList::~MxNextActionDataStartList

// TEMPLATE: LEGO1 0x100c10b0
// MxUtilityList<MxDSSubscriber *>::~MxUtilityList<MxDSSubscriber *>

// TEMPLATE: LEGO1 0x100c1100
// MxUtilityList<MxDSObject *>::~MxUtilityList<MxDSObject *>

// TEMPLATE: LEGO1 0x100c1150
// MxUtilityList<MxNextActionDataStart *>::~MxUtilityList<MxNextActionDataStart *>

// TEMPLATE: LEGO1 0x100c11a0
// List<MxDSSubscriber *>::~List<MxDSSubscriber *>

// TEMPLATE: LEGO1 0x100c11f0
// List<MxDSObject *>::~List<MxDSObject *>

// TEMPLATE: LEGO1 0x100c1240
// List<MxNextActionDataStart *>::~List<MxNextActionDataStart *>

// TEMPLATE: LEGO1 0x100c1bc0 SYMBOL
// ?insert@?$list@PAVMxDSObject@@V?$allocator@PAVMxDSObject@@@@@@QAE?AViterator@1@V21@ABQAVMxDSObject@@@Z

// TEMPLATE: BETA10 0x10150b90
// MxUtilityList<MxDSSubscriber *>::PushBack

// TEMPLATE: BETA10 0x10150cf0
// MxUtilityList<MxDSSubscriber *>::Remove

#endif // MXSTREAMCONTROLLER_H
