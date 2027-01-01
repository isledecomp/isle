#include "mxmusicpresenter.h"

#include "decomp.h"
#include "mxautolock.h"
#include "mxdssound.h"
#include "mxdssubscriber.h"
#include "mxloopingmidipresenter.h"
#include "mxmidipresenter.h"
#include "mxmisc.h"
#include "mxmusicmanager.h"
#include "decomp_pad.h"

DECOMP_PAD(Mxmusicpresenter, 0, 0, 8)

DECOMP_SIZE_ASSERT(MxMusicPresenter, 0x54);
DECOMP_SIZE_ASSERT(MxMIDIPresenter, 0x58);
DECOMP_SIZE_ASSERT(MxLoopingMIDIPresenter, 0x58);

// FUNCTION: LEGO1 0x100c22c0
MxMusicPresenter::MxMusicPresenter()
{
	Init();
}

// FUNCTION: LEGO1 0x100c24e0
MxMusicPresenter::~MxMusicPresenter()
{
	Destroy(TRUE);
}

// FUNCTION: LEGO1 0x100c2540
void MxMusicPresenter::Init()
{
}

// FUNCTION: LEGO1 0x100c2550
void MxMusicPresenter::Destroy(MxBool p_fromDestructor)
{
	if (MusicManager()) {
		MusicManager()->UnregisterPresenter(*this);
	}

	ENTER(m_criticalSection);
	Init();
	m_criticalSection.Leave();

	if (!p_fromDestructor) {
		MxMediaPresenter::Destroy(FALSE);
	}
}

// FUNCTION: LEGO1 0x100c25a0
MxResult MxMusicPresenter::AddToManager()
{
	MxResult result = FAILURE;

	if (MusicManager()) {
		result = SUCCESS;
		MusicManager()->RegisterPresenter(*this);
	}

	return result;
}

// FUNCTION: LEGO1 0x100c25d0
void MxMusicPresenter::Destroy()
{
	Destroy(FALSE);
}

// FUNCTION: LEGO1 0x100c25e0
// FUNCTION: BETA10 0x101531ee
MxMIDIPresenter::MxMIDIPresenter()
{
	Init();
}

// FUNCTION: LEGO1 0x100c27c0
MxMIDIPresenter::~MxMIDIPresenter()
{
	Destroy(TRUE);
}

// FUNCTION: LEGO1 0x100c2820
void MxMIDIPresenter::Init()
{
	m_chunk = NULL;
}

// FUNCTION: LEGO1 0x100c2830
void MxMIDIPresenter::Destroy(MxBool p_fromDestructor)
{
	if (MusicManager()) {
		MusicManager()->DeinitializeMIDI();
	}

	ENTER(m_criticalSection);

	if (m_subscriber && m_chunk) {
		m_subscriber->FreeDataChunk(m_chunk);
	}
	Init();

	m_criticalSection.Leave();

	if (!p_fromDestructor) {
		MxMusicPresenter::Destroy();
	}
}

// FUNCTION: LEGO1 0x100c2890
void MxMIDIPresenter::ReadyTickle()
{
	MxStreamChunk* chunk = NextChunk();

	if (chunk) {
		m_subscriber->FreeDataChunk(chunk);
		ParseExtra();
		ProgressTickleState(e_starting);
	}
}

// FUNCTION: LEGO1 0x100c28d0
void MxMIDIPresenter::StartingTickle()
{
	MxStreamChunk* chunk = CurrentChunk();

	if (chunk && m_action->GetElapsedTime() >= chunk->GetTime()) {
		ProgressTickleState(e_streaming);
	}
}

// FUNCTION: LEGO1 0x100c2910
void MxMIDIPresenter::StreamingTickle()
{
	if (m_chunk) {
		ProgressTickleState(e_done);
	}
	else {
		m_chunk = NextChunk();
	}
}

// FUNCTION: LEGO1 0x100c2940
void MxMIDIPresenter::DoneTickle()
{
	if (!MusicManager()->GetMIDIInitialized()) {
		EndAction();
	}
}

// FUNCTION: LEGO1 0x100c2960
void MxMIDIPresenter::Destroy()
{
	Destroy(FALSE);
}

// FUNCTION: LEGO1 0x100c2970
MxResult MxMIDIPresenter::PutData()
{
	ENTER(m_criticalSection);

	if (m_currentTickleState == e_streaming && m_chunk && !MusicManager()->GetMIDIInitialized()) {
		SetVolume(((MxDSSound*) m_action)->GetVolume());

		if (MusicManager()->InitializeMIDI(m_chunk->GetData(), 1) != SUCCESS) {
			EndAction();
		}
	}

	m_criticalSection.Leave();
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100c29e0
void MxMIDIPresenter::EndAction()
{
	if (m_action) {
		AUTOLOCK(m_criticalSection);

		MxMediaPresenter::EndAction();
		MusicManager()->DeinitializeMIDI();
	}
}

// FUNCTION: LEGO1 0x100c2a60
void MxMIDIPresenter::SetVolume(MxS32 p_volume)
{
	m_volume = p_volume;
	MusicManager()->SetMultiplier(p_volume);
}

// FUNCTION: LEGO1 0x100c2a80
void MxLoopingMIDIPresenter::StreamingTickle()
{
	if (m_action->GetLoopCount()) {
		MxMIDIPresenter::StreamingTickle();
		return;
	}

	if (!m_chunk) {
		m_chunk = NextChunk();
		return;
	}

	if (m_chunk->GetTime() + m_action->GetDuration() <= m_action->GetElapsedTime()) {
		ProgressTickleState(e_done);
	}
}

// FUNCTION: LEGO1 0x100c2ae0
void MxLoopingMIDIPresenter::DoneTickle()
{
	if (m_action->GetLoopCount()) {
		MxMIDIPresenter::DoneTickle();
	}
	else {
		EndAction();
	}
}

// FUNCTION: LEGO1 0x100c2b00
MxResult MxLoopingMIDIPresenter::PutData()
{
	ENTER(m_criticalSection);

	if (m_currentTickleState == e_streaming && m_chunk && !MusicManager()->GetMIDIInitialized()) {
		SetVolume(((MxDSSound*) m_action)->GetVolume());
		MusicManager()->InitializeMIDI(m_chunk->GetData(), !m_action->GetLoopCount() ? -1 : m_action->GetLoopCount());
	}

	m_criticalSection.Leave();
	return SUCCESS;
}
