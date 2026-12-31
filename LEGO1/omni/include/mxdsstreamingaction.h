#ifndef MXDSSTREAMINGACTION_H
#define MXDSSTREAMINGACTION_H

#include "mxdsaction.h"

class MxDSBuffer;

// VTABLE: LEGO1 0x100dd088
// VTABLE: BETA10 0x101c2850
// SIZE 0xb4
class MxDSStreamingAction : public MxDSAction {
public:
	MxDSStreamingAction(MxDSAction& p_dsAction, MxU32 p_offset);
	MxDSStreamingAction(MxDSStreamingAction& p_dsStreamingAction);
	~MxDSStreamingAction() override;

	MxDSStreamingAction* CopyFrom(MxDSStreamingAction& p_dsStreamingAction);

	// FUNCTION: LEGO1 0x100cd090
	// FUNCTION: BETA10 0x101565a0
	MxBool HasId(MxU32 p_objectId) override // vtable+0x34
	{
		return m_internalAction ? m_internalAction->HasId(p_objectId) : FALSE;
	}

	void Init();
	void SetAction(MxDSAction* p_dsAction);
	void AdvanceToNextLoop();

	// FUNCTION: BETA10 0x10156530
	MxU32 GetCurrentOffset() { return m_currentOffset; }

	// FUNCTION: BETA10 0x10156380
	MxS32 GetTimeLimit() { return m_timeLimit; }

	// FUNCTION: BETA10 0x10156630
	MxDSBuffer* GetReadBuffer() { return m_readBuffer; }

	// FUNCTION: BETA10 0x101563d0
	MxDSBuffer* GetPendingBuffer() { return m_pendingBuffer; }

	// FUNCTION: BETA10 0x10159190
	MxLong GetTimeOffset() { return m_timeOffset; }

	// FUNCTION: BETA10 0x10159130
	MxDSAction* GetAction() { return m_internalAction; }

	// FUNCTION: BETA10 0x10156580
	MxU32 GetBufferOffset() { return m_bufferOffset; }

	// FUNCTION: BETA10 0x10156550
	void SetCurrentOffset(MxU32 p_currentOffset) { m_currentOffset = p_currentOffset; }

	// FUNCTION: BETA10 0x101563a0
	void SetTimeLimit(MxS32 p_timeLimit) { m_timeLimit = p_timeLimit; }

	// FUNCTION: BETA10 0x10156470
	void SetReadBuffer(MxDSBuffer* p_readBuffer) { m_readBuffer = p_readBuffer; }

	// FUNCTION: BETA10 0x101563f0
	void SetPendingBuffer(MxDSBuffer* p_pendingBuffer) { m_pendingBuffer = p_pendingBuffer; }

	// FUNCTION: BETA10 0x10151150
	void SetBufferOffset(MxU32 p_bufferOffset) { m_bufferOffset = p_bufferOffset; }

	// FUNCTION: BETA10 0x10156650
	void ClearReadBuffer() { m_readBuffer = NULL; }

	// SYNTHETIC: LEGO1 0x100cd0b0
	// SYNTHETIC: BETA10 0x101565f0
	// MxDSStreamingAction::`scalar deleting destructor'

private:
	MxU32 m_currentOffset;        // 0x94
	MxU32 m_bufferOffset;         // 0x98
	MxS32 m_timeLimit;            // 0x9c
	MxDSBuffer* m_readBuffer;     // 0xa0
	MxDSBuffer* m_pendingBuffer;  // 0xa4
	MxLong m_timeOffset;          // 0xa8
	undefined2 m_unk0xac;         // 0xac
	MxDSAction* m_internalAction; // 0xb0
};

#endif // MXDSSTREAMINGACTION_H
