#include "decomp_pad.h"
DECOMP_PAD(MxdiskstreamproviderFront, 0, 1, 2)

#include "mxdiskstreamprovider.h"

#include "mxautolock.h"
#include "mxdiskstreamcontroller.h"
#include "mxdsbuffer.h"
#include "mxdsfile.h"
#include "mxdsstreamingaction.h"
#include "mxmain.h"
#include "mxramstreamprovider.h"
#include "mxstreamcontroller.h"
#include "mxstring.h"
#include "mxthread.h"

#include <assert.h>

DECOMP_SIZE_ASSERT(MxDiskStreamProviderThread, 0x1c)
DECOMP_SIZE_ASSERT(MxDiskStreamProvider, 0x60);

// GLOBAL: LEGO1 0x10102878
MxU32 g_unk0x10102878 = 0;

// FUNCTION: LEGO1 0x100d0f30
MxResult MxDiskStreamProviderThread::Run()
{
	if (m_target) {
		((MxDiskStreamProvider*) m_target)->WaitForWorkToComplete();
	}
	MxThread::Run();
	// They should probably have writen "return MxThread::Run()" but they didn't.
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100d0f50
MxResult MxDiskStreamProviderThread::StartWithTarget(MxDiskStreamProvider* p_target)
{
	m_target = p_target;
	return Start(0x1000, 0);
}

// FUNCTION: LEGO1 0x100d0f70
MxDiskStreamProvider::MxDiskStreamProvider()
{
	m_pFile = NULL;
	m_remainingWork = FALSE;
	m_workQueued = FALSE;
}

// FUNCTION: LEGO1 0x100d1240
MxDiskStreamProvider::~MxDiskStreamProvider()
{
	MxDSObject* action;
	m_workQueued = FALSE;

	do {
		action = NULL;

		{
			AUTOLOCK(m_criticalSection);
			m_list.PopFront(action);
		}

		if (!action) {
			break;
		}

		if (((MxDSStreamingAction*) action)->GetReadBuffer()->GetWriteOffset() < 0x20000) {
			g_unk0x10102878--;
		}

		((MxDiskStreamController*) m_pLookup)->AddPendingDelete((MxDSStreamingAction*) action);
	} while (action);

	if (m_remainingWork) {
		m_remainingWork = FALSE;
		m_busySemaphore.Release(1);
		m_thread.Terminate();
	}

	if (m_pFile) {
		delete m_pFile;
	}

	m_pFile = NULL;
}

// FUNCTION: LEGO1 0x100d13d0
MxResult MxDiskStreamProvider::SetResourceToGet(MxStreamController* p_resource)
{
	MxResult result = FAILURE;
	MxString path;
	m_pLookup = p_resource;

	path = (MxString(MxOmni::GetHD()) + p_resource->GetAtom().GetInternal() + ".si");

	m_pFile = new MxDSFile(path.GetData(), 0);
	if (m_pFile != NULL) {
		if (m_pFile->Open(OF_READ) != 0) {
			path = MxString(MxOmni::GetCD()) + p_resource->GetAtom().GetInternal() + ".si";
			m_pFile->SetFileName(path.GetData());

			if (m_pFile->Open(OF_READ) != 0) {
				goto done;
			}
		}

		m_remainingWork = TRUE;
		m_busySemaphore.Init(0, 100);

		if (m_thread.StartWithTarget(this) == SUCCESS && p_resource != NULL) {
			result = SUCCESS;
		}
	}

done:
	return result;
}

DECOMP_PAD(MxdiskstreamproviderVTable0x20, 0, 1, 5)

// FUNCTION: LEGO1 0x100d15e0
void MxDiskStreamProvider::VTable0x20(MxDSAction* p_action)
{
	MxDSObject* action;

	if (p_action->GetObjectId() == -1) {
		m_workQueued = FALSE;

		do {
			action = NULL;

			{
				AUTOLOCK(m_criticalSection);
				m_list.PopFront(action);
			}

			if (!action) {
				return;
			}

			if (((MxDSStreamingAction*) action)->GetReadBuffer()->GetWriteOffset() < 0x20000) {
				g_unk0x10102878--;
			}

			((MxDiskStreamController*) m_pLookup)->AddPendingDelete((MxDSStreamingAction*) action);
		} while (action);
	}
	else {
		do {
			{
				AUTOLOCK(m_criticalSection);
				action = (MxDSStreamingAction*) m_list.FindAndErase(p_action);
			}

			if (!action) {
				return;
			}

			if (((MxDSStreamingAction*) action)->GetReadBuffer()->GetWriteOffset() < 0x20000) {
				g_unk0x10102878--;
			}

			((MxDiskStreamController*) m_pLookup)->AddPendingDelete((MxDSStreamingAction*) action);
		} while (action);
	}
}

// FUNCTION: LEGO1 0x100d1750
// FUNCTION: BETA10 0x101632b8
MxResult MxDiskStreamProvider::WaitForWorkToComplete()
{
	while (m_remainingWork) {
		m_busySemaphore.Acquire(INFINITE);
		if (m_workQueued) {
			PerformWork();
		}
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100d1780
MxResult MxDiskStreamProvider::QueueWork(MxDSStreamingAction* p_action)
{
	if (!m_remainingWork) {
		assert("Queueing request after provider stop. Try to ignore..." == NULL);
		return FAILURE;
	}

	if (p_action->GetTimeLimit() > 0 && !p_action->GetReadBuffer()) {
		MxDSBuffer* buffer = new MxDSBuffer();

		if (!buffer) {
			return FAILURE;
		}

		if (buffer->AllocateBuffer(GetFileSize(), MxDSBuffer::e_allocate) != SUCCESS) {
			delete buffer;
			return FAILURE;
		}

		p_action->SetReadBuffer(buffer);
	}

	if (p_action->GetReadBuffer()->GetWriteOffset() < 0x20000) {
		g_unk0x10102878++;
	}

	{
		AUTOLOCK(m_criticalSection);
		m_list.PushBack(p_action);
	}

	m_workQueued = TRUE;
	m_busySemaphore.Release(1);
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100d18f0
void MxDiskStreamProvider::PerformWork()
{
	MxDiskStreamController* controller = (MxDiskStreamController*) m_pLookup;
	MxDSObject* streamingAction = NULL;

	{
		AUTOLOCK(m_criticalSection);
		if (!m_list.empty()) {
			streamingAction = m_list.front();

			if (streamingAction && !CanStartWork((MxDSStreamingAction*) streamingAction)) {
				m_thread.Sleep(500);
				m_busySemaphore.Release(1);
				return;
			}
		}
	}

	MxDSBuffer* buffer;

	{
		AUTOLOCK(m_criticalSection);

		if (!m_list.PopFront(streamingAction)) {
			goto done;
		}
	}

	if (((MxDSStreamingAction*) streamingAction)->GetReadBuffer()->GetWriteOffset() < 0x20000) {
		g_unk0x10102878--;
	}

	buffer = ((MxDSStreamingAction*) streamingAction)->GetReadBuffer();

	if (m_pFile->GetPosition() == ((MxDSStreamingAction*) streamingAction)->GetBufferOffset() ||
		m_pFile->Seek(((MxDSStreamingAction*) streamingAction)->GetBufferOffset(), SEEK_SET) == 0) {
		buffer->SetStartOffset(m_pFile->GetPosition());

		if (m_pFile->ReadToBuffer(buffer) == SUCCESS) {
			buffer->SetEndOffset(m_pFile->GetPosition());

			if (((MxDSStreamingAction*) streamingAction)->GetTimeLimit() > 0) {
				ProcessBufferedData(((MxDSStreamingAction*) streamingAction));
			}
			else {
				if (m_pLookup == NULL || !((MxDiskStreamController*) m_pLookup)->GetUnk0xc4()) {
					controller->AddPendingDelete(((MxDSStreamingAction*) streamingAction));
				}
				else {
					controller->AddLoadedAction(((MxDSStreamingAction*) streamingAction));
				}
			}

			streamingAction = NULL;
		}
	}

done:
	if (streamingAction) {
		controller->AddPendingDelete(((MxDSStreamingAction*) streamingAction));
	}

	m_thread.Sleep(0);
}

// FUNCTION: LEGO1 0x100d1af0
MxBool MxDiskStreamProvider::CanStartWork(MxDSStreamingAction* p_action)
{
	if (p_action->GetReadBuffer()->GetWriteOffset() == 0x20000) {
		return g_unk0x10102878 == 0;
	}

	return TRUE;
}

// FUNCTION: LEGO1 0x100d1b20
// FUNCTION: BETA10 0x10163712
MxResult MxDiskStreamProvider::ProcessBufferedData(MxDSStreamingAction* p_action)
{
	MxDSBuffer* buffer = new MxDSBuffer();

	if (!buffer) {
		return FAILURE;
	}

	MxU32 size = (p_action->GetPendingBuffer() ? p_action->GetPendingBuffer()->GetWriteOffset() : 0) +
				 p_action->GetReadBuffer()->GetWriteOffset() -
				 (p_action->GetCurrentOffset() - p_action->GetBufferOffset());

	if (buffer->AllocateBuffer(size, MxDSBuffer::e_allocate) != SUCCESS) {
		delete buffer;
		return FAILURE;
	}

	MxU8* data;

	if (p_action->GetPendingBuffer()) {
		buffer->CopyFrom(p_action->GetPendingBuffer());
		data = buffer->GetBuffer() + p_action->GetPendingBuffer()->GetWriteOffset();

		memcpy(data, p_action->GetReadBuffer()->GetBuffer(), p_action->GetReadBuffer()->GetWriteOffset());

		delete p_action->GetPendingBuffer();
	}
	else {
		data = buffer->GetBuffer();

		memcpy(
			data,
			p_action->GetReadBuffer()->GetBuffer() + (p_action->GetCurrentOffset() - p_action->GetBufferOffset()),
			size
		);
	}

	p_action->SetPendingBuffer(buffer);

#define IntoType(p) ((MxU32*) (p))

	while (data) {
		if (*IntoType(data) != FOURCC('M', 'x', 'O', 'b') &&
			*MxStreamChunk::IntoTime(data) > p_action->GetTimeLimit()) {
			*IntoType(data) = FOURCC('p', 'a', 'd', ' ');

			// DECOMP: prefer order that matches retail versus beta
			*(MxU32*) (data + 4) = buffer->GetBuffer() + buffer->GetWriteOffset() - data - 8;
			memset(data + 8, 0, *(MxU32*) (data + 4));
			size = ReadData(buffer->GetBuffer(), buffer->GetWriteOffset());

			buffer = new MxDSBuffer();
			if (buffer == NULL || buffer->AllocateBuffer(size, MxDSBuffer::e_allocate) != SUCCESS) {
				delete buffer;
				return FAILURE;
			}

			memcpy(buffer->GetBuffer(), p_action->GetPendingBuffer()->GetBuffer(), size);
			p_action->GetPendingBuffer()->SetMode(MxDSBuffer::e_allocate);
			delete p_action->GetPendingBuffer();

			buffer->SetMode(MxDSBuffer::e_unknown);
			p_action->SetPendingBuffer(buffer);
			MxU32 unk0x14 = p_action->GetReadBuffer()->GetStartOffset();

			for (data = p_action->GetReadBuffer()->GetBuffer();
				 *MxStreamChunk::IntoTime(data) <= p_action->GetTimeLimit();
				 data = MxDSChunk::End(data)) {
				unk0x14 += MxDSChunk::Size(data);
			}

			p_action->SetCurrentOffset(unk0x14);
			p_action->SetBufferOffset(p_action->GetReadBuffer()->GetStartOffset());
			delete p_action->GetReadBuffer();
			p_action->ClearReadBuffer();
			((MxDiskStreamController*) m_pLookup)->AddRestartAction(p_action);
			return SUCCESS;
		}

		data = buffer->FindNextChunk(data);
	}

	p_action->SetCurrentOffset(GetFileSize() + p_action->GetBufferOffset());
	p_action->SetBufferOffset(GetFileSize() + p_action->GetBufferOffset());
	QueueWork(p_action);
	return SUCCESS;

#undef IntoType
}

// FUNCTION: LEGO1 0x100d1e90
MxU32 MxDiskStreamProvider::GetFileSize()
{
	return m_pFile->GetBufferSize();
}

// FUNCTION: LEGO1 0x100d1ea0
MxS32 MxDiskStreamProvider::GetStreamBuffersNum()
{
	return m_pFile->GetStreamBuffersNum();
}

// FUNCTION: LEGO1 0x100d1eb0
MxU32 MxDiskStreamProvider::GetLengthInDWords()
{
	return m_pFile->GetLengthInDWords();
}

// FUNCTION: LEGO1 0x100d1ec0
MxU32* MxDiskStreamProvider::GetBufferForDWords()
{
	return m_pFile->GetBuffer();
}
