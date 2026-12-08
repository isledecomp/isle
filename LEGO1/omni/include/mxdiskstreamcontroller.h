#ifndef MXDISKSTREAMCONTROLLER_H
#define MXDISKSTREAMCONTROLLER_H

#include "decomp.h"
#include "mxdsbuffer.h"
#include "mxstl/stlcompat.h"
#include "mxstreamcontroller.h"
#include "mxtypes.h"

#include <string.h>

class MxDSStreamingAction;

// VTABLE: LEGO1 0x100dccb8
// VTABLE: BETA10 0x101c2818
// SIZE 0xc8
class MxDiskStreamController : public MxStreamController {
public:
	MxDiskStreamController();
	~MxDiskStreamController() override;

	MxResult Tickle() override; // vtable+0x08

	// FUNCTION: LEGO1 0x100c7360
	// FUNCTION: BETA10 0x10155c00
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x10102144
		return "MxDiskStreamController";
	}

	// FUNCTION: LEGO1 0x100c7370
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, MxDiskStreamController::ClassName()) || MxStreamController::IsA(p_name);
	}

	MxResult Open(const char* p_filename) override;       // vtable+0x14
	MxResult VTable0x18(undefined4, undefined4) override; // vtable+0x18
	MxResult VTable0x20(MxDSAction* p_action) override;   // vtable+0x20
	MxResult VTable0x24(MxDSAction* p_action) override;   // vtable+0x24
	MxDSStreamingAction* VTable0x28() override;           // vtable+0x28
	MxResult VTable0x30(MxDSAction* p_action) override;   // vtable+0x30
	virtual MxResult VTable0x34(undefined4);              // vtable+0x34

	MxBool GetUnk0xc4() const { return m_unk0xc4; }

	MxResult AddRestartAction(MxDSStreamingAction* p_action);
	void DeleteStreamingAction(MxDSStreamingAction* p_action);
	void AddLoadedAction(MxDSStreamingAction* p_streamingaction);
	void CancelAction(MxDSAction* p_action);
	void InsertToList74(MxDSBuffer* p_buffer);
	void AddPendingDelete(MxDSStreamingAction* p_streamingAction);

private:
	MxDSObjectList m_list0x64;           // 0x64
	MxBool m_unk0x70;                    // 0x70
	list<MxDSBuffer*> m_list0x74;        // 0x74
	MxDSObjectList m_list0x80;           // 0x80
	undefined2 m_activeBufferCount;      // 0x8c
	MxDSObjectList m_list0x90;           // 0x90
	MxCriticalSection m_critical9c;      // 0x9c
	MxDSObjectList m_list0xb8;           // 0xb8
	MxBool m_unk0xc4;                    // 0xc4

	void FUN_100c7970();
	void ReleaseBuffer(MxDSBuffer* p_buffer);
	MxResult ProcessNextReadyAction();
	void StartPendingReads();
	MxDSStreamingAction* FindNextReadyAction();
	MxResult ProcessLoadedAction(MxDSStreamingAction* p_action);
	void ReleaseUnreferencedBuffers();
	void FlushPendingDeletes();
};

// TEMPLATE: LEGO1 0x100c14d0 SYMBOL
// ?erase@?$list@PAVMxDSObject@@V?$allocator@PAVMxDSObject@@@@@@QAE?AViterator@1@V21@@Z

// TEMPLATE: LEGO1 0x100c7330 SYMBOL
// ?_Buynode@?$list@PAVMxDSObject@@V?$allocator@PAVMxDSObject@@@@@@IAEPAU_Node@1@PAU21@0@Z

// TEMPLATE: LEGO1 0x100c7420 SYMBOL
// ??1?$list@PAVMxDSBuffer@@V?$allocator@PAVMxDSBuffer@@@@@@QAE@XZ

// TEMPLATE: LEGO1 0x100c7490 SYMBOL
// ?_Buynode@?$list@PAVMxDSBuffer@@V?$allocator@PAVMxDSBuffer@@@@@@IAEPAU_Node@1@PAU21@0@Z

// SYNTHETIC: LEGO1 0x100c74c0
// MxDiskStreamController::`scalar deleting destructor'

// TEMPLATE: LEGO1 0x100c74e0
// List<MxDSBuffer *>::~List<MxDSBuffer *>

// TEMPLATE: LEGO1 0x100c7ef0 SYMBOL
// ?insert@?$list@PAVMxNextActionDataStart@@V?$allocator@PAVMxNextActionDataStart@@@@@@QAE?AViterator@1@V21@ABQAVMxNextActionDataStart@@@Z

// TEMPLATE: BETA10 0x10150e60
// MxUtilityList<MxNextActionDataStart *>::PushBack

// TEMPLATE: BETA10 0x10150ff0
// MxUtilityList<MxDSObject *>::PushBack

#endif // MXDISKSTREAMCONTROLLER_H
