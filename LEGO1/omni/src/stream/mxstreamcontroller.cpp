#include "mxstreamcontroller.h"

#include "mxautolock.h"
#include "mxdebug.h"
#include "mxdsmultiaction.h"
#include "mxdsstreamingaction.h"
#include "mxmisc.h"
#include "mxnextactiondatastart.h"
#include "mxstl/stlcompat.h"
#include "mxstreamchunk.h"
#include "mxstreamprovider.h"
#include "mxtimer.h"
#include "mxutilities.h"

#include <assert.h>
#include "decomp_pad.h"

DECOMP_SIZE_ASSERT(MxStreamController, 0x64)
DECOMP_SIZE_ASSERT(MxNextActionDataStart, 0x14)
DECOMP_SIZE_ASSERT(MxNextActionDataStartList, 0x0c)

DECOMP_PAD(MxstreamcontrollerMxStreamController, 0, 0, 4)

// FUNCTION: LEGO1 0x100c0b90
MxStreamController::MxStreamController()
{
	m_provider = NULL;
	m_unk0x2c = NULL;
	m_action0x60 = NULL;
}

// FUNCTION: LEGO1 0x100c1290
// FUNCTION: BETA10 0x1014e354
MxStreamController::~MxStreamController()
{
	MxTrace("Destroy %s controller.\n", m_atom.GetInternal());
	AUTOLOCK(m_criticalSection);

	MxDSSubscriber* subscriber;
	while (m_subscribers.PopFront(subscriber)) {
		delete subscriber;
	}

	MxDSObject* action;
	while (m_streamingActions.PopFront(action)) {
		delete action;
	}

	if (m_provider) {
		MxStreamProvider* provider = m_provider;
		m_provider = NULL;
#ifdef COMPAT_MODE
		{
			MxDSAction action;
			provider->VTable0x20(&action);
		}
#else
		provider->VTable0x20(&MxDSAction());
#endif
		delete provider;
	}

	if (m_unk0x2c) {
		delete m_unk0x2c;
		m_unk0x2c = NULL;
	}

	while (!m_pendingActions.empty()) {
		MxDSObject* object = m_pendingActions.front();
		m_pendingActions.pop_front();
		delete object;
	}
}

// FUNCTION: LEGO1 0x100c1520
// FUNCTION: BETA10 0x1014e652
MxResult MxStreamController::Open(const char* p_filename)
{
	char sourceName[256];
	AUTOLOCK(m_criticalSection);

	MakeSourceName(sourceName, p_filename);
	m_atom = MxAtomId(sourceName, e_lowerCase2);
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c15d0
// FUNCTION: BETA10 0x1014e730
void MxStreamController::AddSubscriber(MxDSSubscriber* p_subscriber)
{
	m_subscribers.PushBack(p_subscriber);
}

DECOMP_PAD(MxstreamcontrollerRemoveSubscriber, 0, 2, 3)
DECOMP_PAD_CALLS(MxstreamcontrollerRemoveSubscriber, 0, 9)

// FUNCTION: LEGO1 0x100c1620
// FUNCTION: BETA10 0x1014e7b4
void MxStreamController::RemoveSubscriber(MxDSSubscriber* p_subscriber)
{
	m_subscribers.remove(p_subscriber);
}

// FUNCTION: LEGO1 0x100c1690
// FUNCTION: BETA10 0x1014e838
MxResult MxStreamController::VTable0x20(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);

	MxResult result;
	MxU32 offset = 0;

	MxS32 objectId = p_action->GetObjectId();
	MxStreamProvider* provider = m_provider;

	if ((MxS32) provider->GetLengthInDWords() > objectId) {
		offset = provider->GetBufferForDWords()[objectId];
	}

	if (offset) {
		result = VTable0x2c(p_action, offset);
	}
	else {
		result = FAILURE;
	}

	return result;
}

// FUNCTION: LEGO1 0x100c1740
// FUNCTION: BETA10 0x1014e922
MxResult MxStreamController::VTable0x24(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	VTable0x30(p_action);
	m_action0x60 = (MxDSAction*) m_pendingActions.FindAndErase(p_action);

	if (m_action0x60 == NULL) {
		return FAILURE;
	}
	else {
		p_action->SetInstance(m_action0x60->GetInstance());
		p_action->SetObjectId(m_action0x60->GetObjectId());
		return SendDoneChunk(m_action0x60);
	}
}

// FUNCTION: LEGO1 0x100c1800
// FUNCTION: BETA10 0x1014ea36
MxResult MxStreamController::AddNextActionDataStart(MxDSAction* p_action, MxU32 p_val)
{
	MxNextActionDataStart* dataActionStart =
		new MxNextActionDataStart(p_action->GetObjectId(), p_action->GetInstance(), p_val);
	if (dataActionStart == NULL) {
		return FAILURE;
	}

	m_nextActionList.PushBack(dataActionStart);
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c1a00
// FUNCTION: BETA10 0x1014eb04
MxResult MxStreamController::AddStreamingAction(MxDSAction* p_action, MxU32 p_offset)
{
	if (p_action->GetInstance() == -1) {
		MxS16 maxInstance = -1;
		MxDSObjectList::iterator it;

		// These loops might be a template function in the list classes
		for (it = m_pendingActions.begin(); it != m_pendingActions.end(); it++) {
			MxDSObject* action = *it;

			if (action->GetObjectId() == p_action->GetObjectId()) {
				maxInstance = Max(maxInstance, action->GetInstance());
			}
		}

		if (maxInstance == -1) {
			MxDSObject* action;

			for (it = m_streamingActions.begin(); it != m_streamingActions.end(); it++) {
				action = *it;

				if (action->GetObjectId() == p_action->GetObjectId()) {
					maxInstance = Max(maxInstance, action->GetInstance());
				}
			}

			if (maxInstance == -1) {
				for (MxDSSubscriberList::iterator it = m_subscribers.begin(); it != m_subscribers.end(); it++) {
					MxDSSubscriber* subscriber = *it;

					if (subscriber->GetObjectId() == p_action->GetObjectId()) {
						maxInstance = Max(maxInstance, subscriber->GetInstance());
					}
				}
			}
		}

		p_action->SetInstance(maxInstance + 1);
	}
	else {
		if (m_streamingActions.Find(p_action)) {
			return FAILURE;
		}
	}

	MxDSStreamingAction* streamingAction = new MxDSStreamingAction(*p_action, p_offset);

	if (!streamingAction) {
		return FAILURE;
	}

	assert(m_provider);
	MxU32 fileSize = m_provider->GetFileSize();
	streamingAction->SetBufferOffset(fileSize * (p_offset / fileSize));
	streamingAction->SetObjectId(p_action->GetObjectId());

	MxLong time = Timer()->GetTime();
	streamingAction->SetTimeStarted(time);

	m_streamingActions.PushBack(streamingAction);
	return SUCCESS;
}

DECOMP_PAD(MxstreamcontrollerVTable0x2c, 0, 2, 0)
DECOMP_PAD_CALLS(MxstreamcontrollerVTable0x2c, 3, 7)

// FUNCTION: LEGO1 0x100c1c10
// FUNCTION: BETA10 0x1014ed8c
MxResult MxStreamController::VTable0x2c(MxDSAction* p_action, MxU32 p_bufferval)
{
	AUTOLOCK(m_criticalSection);

	if (AddStreamingAction(p_action, p_bufferval) != SUCCESS) {
		return FAILURE;
	}

	assert(m_provider);
	return AddNextActionDataStart(p_action, (p_bufferval / m_provider->GetFileSize()) * m_provider->GetFileSize());
}

// FUNCTION: LEGO1 0x100c1ce0
// FUNCTION: BETA10 0x1014eeb5
MxResult MxStreamController::VTable0x30(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	MxResult result = FAILURE;
	MxDSObject* action = m_streamingActions.FindAndErase(p_action);

	if (action != NULL) {
		MxNextActionDataStart* data = m_nextActionList.FindAndErase(action->GetObjectId(), action->GetInstance());
		delete action;
		delete data;
		result = SUCCESS;
	}

	return result;
}

// FUNCTION: LEGO1 0x100c1da0
// FUNCTION: BETA10 0x1014efdc
MxResult MxStreamController::InsertActionToList54(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	MxDSAction* action = p_action->Clone();

	if (action == NULL) {
		return FAILURE;
	}
	else {
		m_pendingActions.PushBack(action);
		return SUCCESS;
	}
}

// FUNCTION: LEGO1 0x100c1e70
// FUNCTION: BETA10 0x1014f0a1
MxPresenter* MxStreamController::GetOriginPresenter(MxDSAction& p_action)
{
	AUTOLOCK(m_criticalSection);
	MxPresenter* result = NULL;

	if (p_action.GetObjectId() != -1) {
		MxDSObject* action = m_streamingActions.Find(&p_action);
		if (action != NULL) {
			result = action->GetOriginPresenter();
		}
	}

	return result;
}

// FUNCTION: LEGO1 0x100c1f00
// FUNCTION: BETA10 0x1014f162
MxResult MxStreamController::SendDoneChunk(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);

	MxU32 objectId = p_action->GetObjectId();
	MxStreamChunk* chunk = new MxStreamChunk;

	if (!chunk) {
		return FAILURE;
	}

	chunk->SetChunkFlags(DS_CHUNK_BIT3);
	chunk->SetObjectId(objectId);

	if (chunk->SendChunk(m_subscribers, FALSE, p_action->GetInstance()) != SUCCESS) {
		delete chunk;
	}

	if (p_action->IsA("MxDSMultiAction")) {
		MxDSActionList* actions = ((MxDSMultiAction*) p_action)->GetActionList();
		MxDSActionListCursor cursor(actions);
		MxDSAction* action;

		while (cursor.Next(action)) {
			if (SendDoneChunk(action) != SUCCESS) {
				return FAILURE;
			}
		}
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c20b0
// FUNCTION: BETA10 0x1014f37d
MxNextActionDataStart* MxStreamController::FindNextActionDataStartFromStreamingAction(MxDSStreamingAction* p_action)
{
	return m_nextActionList.Find(p_action->GetObjectId(), p_action->GetInstance());
}

// FUNCTION: LEGO1 0x100c20d0
// FUNCTION: BETA10 0x1014f3b5
MxBool MxStreamController::IsStoped(MxDSObject* p_obj)
{
	MxDSSubscriber* subscriber = m_subscribers.Find(p_obj);

	if (subscriber) {
		MxTrace(
			"Subscriber for action (stream %d, instance %d) from %s is still here.\n",
			subscriber->GetObjectId(),
			subscriber->GetInstance(),
			GetAtom().GetInternal()
		);
		return FALSE;
	}

	if (p_obj->IsA("MxDSMultiAction")) {
		MxDSActionListCursor cursor(((MxDSMultiAction*) p_obj)->GetActionList());
		MxDSAction* action;

		while (cursor.Next(action)) {
			if (!IsStoped(action)) {
				return FALSE;
			}
		}
	}

	return TRUE;
}

// FUNCTION: LEGO1 0x100c21e0
// FUNCTION: BETA10 0x1014f4e6
MxNextActionDataStart* MxNextActionDataStartList::Find(MxU32 p_id, MxS16 p_value)
{
	for (iterator it = begin(); it != end(); it++) {
		if (p_id == (*it)->GetObjectId() && p_value == (*it)->GetInstance()) {
			return *it;
		}
	}

	return NULL;
}

// FUNCTION: LEGO1 0x100c2240
// FUNCTION: BETA10 0x1014f58c
MxNextActionDataStart* MxNextActionDataStartList::FindAndErase(MxU32 p_id, MxS16 p_value)
{
	MxNextActionDataStart* match = NULL;

	for (iterator it = begin(); it != end(); it++) {
		if (p_id == (*it)->GetObjectId() && (p_value == -2 || p_value == (*it)->GetInstance())) {
			match = *it;
			erase(it);
			break;
		}
	}

	return match;
}

DECOMP_PAD(MxstreamcontrollerEnd, 1, 1, 1)
