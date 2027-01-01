#include "mxdiskstreamcontroller.h"

#include "mxactionnotificationparam.h"
#include "mxautolock.h"
#include "mxdiskstreamprovider.h"
#include "mxdsstreamingaction.h"
#include "mxmain.h"
#include "mxmisc.h"
#include "mxticklemanager.h"

#include <assert.h>
#include "decomp_pad.h"

DECOMP_SIZE_ASSERT(MxDiskStreamController, 0xc8);

DECOMP_PAD(MxdiskstreamcontrollerMxDiskStreamController, 0, 3, 1)

// FUNCTION: LEGO1 0x100c7120
MxDiskStreamController::MxDiskStreamController()
{
	m_activeBufferCount = 0;
}

DECOMP_PAD(MxdiskstreamcontrollerDestroyMxDiskStreamController, 0, 0, 4)
DECOMP_PAD_CALLS(MxdiskstreamcontrollerDestroyMxDiskStreamController, 0, 1)

// FUNCTION: LEGO1 0x100c7530
// FUNCTION: BETA10 0x10153a2d
MxDiskStreamController::~MxDiskStreamController()
{
	AUTOLOCK(m_criticalSection);

	m_unk0xc4 = FALSE;
	m_unk0x70 = FALSE;

	if (m_provider) {
#ifdef COMPAT_MODE
		{
			MxDSAction action;
			m_provider->VTable0x20(&action);
		}
#else
		m_provider->VTable0x20(&MxDSAction());
#endif
	}

	MxDSObject* object;
	while (m_streamingActions.PopFront(object)) {
		delete object;
	}

	if (m_provider) {
		delete m_provider;
		m_provider = NULL;
	}

	FlushPendingDeletes();

	while (m_list0x80.PopFront(object)) {
		DeleteStreamingAction((MxDSStreamingAction*) object);
	}

	while (m_list0x64.PopFront(object)) {
		DeleteStreamingAction((MxDSStreamingAction*) object);
	}

	while (!m_list0x74.empty()) {
		MxDSBuffer* buffer = m_list0x74.front();
		m_list0x74.pop_front();
		ReleaseBuffer(buffer);
	}

	TickleManager()->UnregisterClient(this);
}

// FUNCTION: LEGO1 0x100c7790
// FUNCTION: BETA10 0x10153ea8
MxResult MxDiskStreamController::Open(const char* p_filename)
{
	AUTOLOCK(m_criticalSection);
	MxResult result = MxStreamController::Open(p_filename);

	if (result != SUCCESS) {
		goto done;
	}

	m_provider = new MxDiskStreamProvider();
	if (m_provider == NULL) {
		result = FAILURE;
		goto done;
	}

	result = m_provider->SetResourceToGet(this);
	if (result != SUCCESS) {
		delete m_provider;
		m_provider = NULL;
		goto done;
	}

	TickleManager()->RegisterClient(this, 10);

done:
	return result;
}

// FUNCTION: LEGO1 0x100c7880
// FUNCTION: BETA10 0x10154045
MxResult MxDiskStreamController::VTable0x18(undefined4, undefined4)
{
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c7890
// FUNCTION: BETA10 0x101543bb
MxResult MxDiskStreamController::AddRestartAction(MxDSStreamingAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	if (p_action == NULL) {
		return FAILURE;
	}

	m_list0x80.PushBack(p_action);
	FUN_100c7970();
	return SUCCESS;
}

DECOMP_PAD(MxdiskstreamcontrollerVTable0x34, 0, 0, 5)
DECOMP_PAD_CALLS(MxdiskstreamcontrollerVTable0x34, 0, 7)

// FUNCTION: LEGO1 0x100c7960
// FUNCTION: BETA10 0x1015447a
MxResult MxDiskStreamController::VTable0x34(undefined4)
{
	return FAILURE;
}

// FUNCTION: LEGO1 0x100c7970
// FUNCTION: BETA10 0x101545ff
void MxDiskStreamController::FUN_100c7970()
{
	// Empty
}

// FUNCTION: LEGO1 0x100c7980
// FUNCTION: BETA10 0x10154848
void MxDiskStreamController::StartPendingReads()
{
	MxDSBuffer* buffer;
	MxDSStreamingAction* request = NULL;

	{
		AUTOLOCK(m_criticalSection);
		assert(m_provider);

		if (m_streamingActions.size() && m_activeBufferCount < m_provider->GetStreamBuffersNum()) {
			buffer = new MxDSBuffer();
			assert(buffer);

			if (buffer->AllocateBuffer(m_provider->GetFileSize(), MxDSBuffer::e_chunk) != SUCCESS) {
				if (buffer) {
					delete buffer;
				}
				return;
			}

			request = VTable0x28();
			assert(request);

			if (!request) {
				if (buffer) {
					delete buffer;
				}
				return;
			}

			request->SetReadBuffer(buffer);
			m_activeBufferCount++;
		}
	}

	if (request) {
		((MxDiskStreamProvider*) m_provider)->QueueWork(request);
	}
}

// FUNCTION: LEGO1 0x100c7ac0
// FUNCTION: BETA10 0x10154abb
MxDSStreamingAction* MxDiskStreamController::VTable0x28()
{
	AUTOLOCK(m_criticalSection);
	MxDSObject* oldAction;

	assert(m_provider);
	MxDSStreamingAction* request = NULL;
	MxU32 filesize = m_provider->GetFileSize();

	if (!m_streamingActions.PopFront(oldAction)) {
		goto done;
	}

	request = new MxDSStreamingAction((MxDSStreamingAction&) *oldAction);
	assert(request);

	if (!request) {
		goto done;
	}

	((MxDSStreamingAction*) oldAction)->SetCurrentOffset(request->GetBufferOffset() + filesize);
	((MxDSStreamingAction*) oldAction)->SetBufferOffset(((MxDSStreamingAction*) oldAction)->GetCurrentOffset());
	m_streamingActions.PushBack(oldAction);

done:
	return request;
}

// FUNCTION: LEGO1 0x100c7c00
MxResult MxDiskStreamController::VTable0x30(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	MxResult result = MxStreamController::VTable0x30(p_action);

	MxDSStreamingAction* item;
	while (TRUE) {
		item = (MxDSStreamingAction*) m_list0x90.FindAndErase(p_action);
		if (item == NULL) {
			break;
		}
		DeleteStreamingAction(item);
	}

	while (TRUE) {
		item = (MxDSStreamingAction*) m_list0x64.FindAndErase(p_action);
		if (item == NULL) {
			break;
		}
		DeleteStreamingAction(item);
	}

	return result;
}

// FUNCTION: LEGO1 0x100c7cb0
void MxDiskStreamController::DeleteStreamingAction(MxDSStreamingAction* p_action)
{
	if (p_action->GetReadBuffer()) {
		ReleaseBuffer(p_action->GetReadBuffer());
	}
	p_action->SetReadBuffer(NULL);
	delete p_action;
}

// FUNCTION: LEGO1 0x100c7ce0
void MxDiskStreamController::ReleaseBuffer(MxDSBuffer* p_buffer)
{
	switch (p_buffer->GetMode()) {
	case MxDSBuffer::e_chunk:
		m_activeBufferCount--;
	case MxDSBuffer::e_allocate:
	case MxDSBuffer::e_unknown:
		delete p_buffer;
		break;
	}
}

// FUNCTION: LEGO1 0x100c7d10
MxResult MxDiskStreamController::ProcessNextReadyAction()
{
	AUTOLOCK(m_criticalSection);
	MxDSStreamingAction* action = FindNextReadyAction();

	if (!action) {
		return FAILURE;
	}

	if (ProcessLoadedAction(action) != SUCCESS) {
		VTable0x24(action);
		DeleteStreamingAction(action);
		return FAILURE;
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c7db0
// FUNCTION: BETA10 0x101551d0
MxDSStreamingAction* MxDiskStreamController::FindNextReadyAction()
{
	AUTOLOCK(m_criticalSection);

	for (MxNextActionDataStartList::iterator it = m_nextActionList.begin(); it != m_nextActionList.end(); it++) {
		MxNextActionDataStart* data = *it;

		for (MxDSObjectList::iterator it2 = m_list0x64.begin(); it2 != m_list0x64.end(); it2++) {
			MxDSStreamingAction* streamingAction = (MxDSStreamingAction*) *it2;

			if (streamingAction->GetObjectId() == data->GetObjectId() &&
				streamingAction->GetInstance() == data->GetInstance() &&
				streamingAction->GetBufferOffset() == data->GetData()) {
				m_nextActionList.erase(it);

				data->SetData(m_provider->GetFileSize() + data->GetData());
				m_nextActionList.PushBack(data);

				m_list0x64.erase(it2);
				return streamingAction;
			}
		}
	}

	return NULL;
}

DECOMP_PAD(MxdiskstreamcontrollerAddLoadedAction, 0, 0, 2)
DECOMP_PAD_CALLS(MxdiskstreamcontrollerAddLoadedAction, 1, 2)

// FUNCTION: LEGO1 0x100c7f40
// FUNCTION: BETA10 0x101553e0
void MxDiskStreamController::AddLoadedAction(MxDSStreamingAction* p_streamingaction)
{
	AUTOLOCK(m_criticalSection);
	if (p_streamingaction) {
		m_list0x64.PushBack(p_streamingaction);
	}
}

// FUNCTION: LEGO1 0x100c7ff0
// FUNCTION: BETA10 0x10155471
MxResult MxDiskStreamController::VTable0x20(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	MxDSStreamingAction* entry = (MxDSStreamingAction*) m_list0x80.Find(p_action); // TODO: is this a seperate class?

	if (entry) {
		MxDSStreamingAction* action = new MxDSStreamingAction(*p_action, 0);
		action->SetOriginPresenter(entry->GetOriginPresenter());
		action->SetNotificationObject(entry->GetNotificationObject());
		action->SetOrigin(entry->GetOrigin());
		action->SetReadBuffer(entry->GetPendingBuffer());

		AddLoadedAction(action);

		if (VTable0x2c(p_action, entry->GetCurrentOffset()) != SUCCESS) {
			return FAILURE;
		}
	}
	else if (MxStreamController::VTable0x20(p_action) != SUCCESS) {
		return FAILURE;
	}

	m_unk0x70 = TRUE;
	m_unk0xc4 = TRUE;
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c8120
void MxDiskStreamController::CancelAction(MxDSAction* p_action)
{
	VTable0x30(p_action);

	if (m_provider) {
		m_provider->VTable0x20(p_action);
	}

	while (TRUE) {
		MxDSObject* found = m_pendingActions.FindAndErase(p_action);
		if (!found) {
			break;
		}
		delete found;
	}
}

// FUNCTION: LEGO1 0x100c8160
MxResult MxDiskStreamController::VTable0x24(MxDSAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	if (m_pendingActions.Find(p_action) == NULL) {
		if (VTable0x30(p_action) == SUCCESS) {
			MxOmni::GetInstance()->NotifyCurrentEntity(
				MxEndActionNotificationParam(c_notificationEndAction, NULL, p_action, TRUE)
			);
		}
	}

	MxDSAction action;
	if (m_provider) {
		m_provider->VTable0x20(p_action);
	}

	do {
		if (m_action0x60 != NULL) {
			delete m_action0x60;
			m_action0x60 = NULL;
		}

		action = *p_action;
		MxStreamController::VTable0x24(&action);
	} while (m_action0x60 != NULL);

	if (m_streamingActions.empty()) {
		m_unk0x70 = FALSE;
		m_unk0xc4 = FALSE;
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c8360
MxResult MxDiskStreamController::ProcessLoadedAction(MxDSStreamingAction* p_action)
{
	AUTOLOCK(m_criticalSection);
	MxDSBuffer* buffer = p_action->GetReadBuffer();
	MxDSStreamingAction* action2 = (MxDSStreamingAction*) m_list0x90.FindAndErase(p_action);
	buffer->Seek(p_action->GetCurrentOffset() - p_action->GetBufferOffset());
	buffer->ProcessBuffer(this, p_action, &action2);

	if (buffer->GetRefCount()) {
		p_action->SetReadBuffer(NULL);
		InsertToList74(buffer);
	}

	if (action2) {
		if (action2->GetReadBuffer() == NULL) {
			DeleteStreamingAction(action2);
		}
		else {
			if (action2->GetObjectId() == -1) {
				action2->SetObjectId(p_action->GetObjectId());
			}

			m_list0x90.PushBack(action2);
		}
	}

	DeleteStreamingAction(p_action);
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c84a0
// FUNCTION: BETA10 0x10155a05
void MxDiskStreamController::InsertToList74(MxDSBuffer* p_buffer)
{
	AUTOLOCK(m_criticalSection);
	m_list0x74.push_back(p_buffer);
}

// FUNCTION: LEGO1 0x100c8540
// FUNCTION: BETA10 0x10155a8c
void MxDiskStreamController::ReleaseUnreferencedBuffers()
{
	AUTOLOCK(m_criticalSection);
	for (list<MxDSBuffer*>::iterator it = m_list0x74.begin(); it != m_list0x74.end();) {
		MxDSBuffer* buf = *it;
		if (buf->GetRefCount() == 0) {
			m_list0x74.erase(it++);
			ReleaseBuffer(buf);
		}
		else {
			it++;
		}
	}

	if (m_nextActionList.empty()) {
		while (!m_list0x64.empty()) {
			MxDSStreamingAction* action = (MxDSStreamingAction*) m_list0x64.front();
			m_list0x64.pop_front();
			DeleteStreamingAction(action);
		}
	}
}

DECOMP_PAD(MxdiskstreamcontrollerTickle, 0, 0, 7)
DECOMP_PAD_CALLS(MxdiskstreamcontrollerTickle, 3, 1)

// FUNCTION: LEGO1 0x100c8640
// FUNCTION: BETA10 0x10155ba0
MxResult MxDiskStreamController::Tickle()
{
	if (m_unk0xc4) {
		ProcessNextReadyAction();
	}

	ReleaseUnreferencedBuffers();
	FlushPendingDeletes();

	if (m_unk0x70) {
		StartPendingReads();
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c8670
void MxDiskStreamController::AddPendingDelete(MxDSStreamingAction* p_streamingAction)
{
	AUTOLOCK(m_critical9c);
	m_list0xb8.push_back(p_streamingAction);
}

// FUNCTION: LEGO1 0x100c8720
void MxDiskStreamController::FlushPendingDeletes()
{
	AUTOLOCK(m_critical9c);

	MxDSStreamingAction* action;
	while (!m_list0xb8.empty()) {
		action = (MxDSStreamingAction*) m_list0xb8.front();
		m_list0xb8.pop_front();
		DeleteStreamingAction(action);
	}
}

DECOMP_PAD(MxdiskstreamcontrollerEnd, 0, 9, 8)
