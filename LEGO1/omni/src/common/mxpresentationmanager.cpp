#include "mxpresentationmanager.h"

#include "decomp.h"
#include "mxautolock.h"
#include "mxmain.h"
#include "mxmisc.h"
#include "mxpresenter.h"
#include "mxticklemanager.h"
#include "mxticklethread.h"
#include "mxtimer.h"
#include "decomp_pad.h"

DECOMP_PAD(Mxpresentationmanager, 0, 1, 1)

DECOMP_SIZE_ASSERT(MxPresentationManager, 0x2c);
DECOMP_SIZE_ASSERT(MxPresenterList, 0x18);
DECOMP_SIZE_ASSERT(MxPresenterListCursor, 0x10);
DECOMP_SIZE_ASSERT(MxTickleThread, 0x20)

// FUNCTION: LEGO1 0x100b84c0
// FUNCTION: BETA10 0x10144680
MxPresentationManager::MxPresentationManager()
{
	Init();
}

// FUNCTION: LEGO1 0x100b8560
// FUNCTION: BETA10 0x10144712
MxPresentationManager::~MxPresentationManager()
{
	Destroy();
}

// FUNCTION: LEGO1 0x100b85d0
// FUNCTION: BETA10 0x1014479b
MxResult MxPresentationManager::Init()
{
	this->m_presenters = NULL;
	this->m_thread = NULL;
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100b85e0
// FUNCTION: BETA10 0x101447c5
MxResult MxPresentationManager::Create()
{
	// This validates the name of the source code file (and hence also the name of the class)
	AUTOLOCK(m_criticalSection);

	this->m_presenters = new MxPresenterList;

	if (!this->m_presenters) {
		this->Destroy();
		return FAILURE;
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100b8710
// FUNCTION: BETA10 0x101448e4
void MxPresentationManager::Destroy()
{
	AUTOLOCK(m_criticalSection);

	if (this->m_presenters) {
		delete this->m_presenters;
	}

	Init();
}

// FUNCTION: LEGO1 0x100b8790
// FUNCTION: BETA10 0x10144993
MxResult MxPresentationManager::Tickle()
{
	AUTOLOCK(m_criticalSection);
	MxPresenter* presenter;
	MxPresenterListCursor cursor(this->m_presenters);

	while (cursor.Next(presenter)) {
		presenter->Tickle();
	}

	cursor.Reset();

	while (cursor.Next(presenter)) {
		presenter->PutData();
	}

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100b88c0
// FUNCTION: BETA10 0x10144a8b
void MxPresentationManager::RegisterPresenter(MxPresenter& p_presenter)
{
	AUTOLOCK(m_criticalSection);

	this->m_presenters->Append(&p_presenter);
}

// FUNCTION: LEGO1 0x100b8980
// FUNCTION: BETA10 0x10144b0c
void MxPresentationManager::UnregisterPresenter(MxPresenter& p_presenter)
{
	AUTOLOCK(m_criticalSection);
	MxPresenterListCursor cursor(this->m_presenters);

	if (cursor.Find(&p_presenter)) {
		cursor.Detach();
	}
}

// FUNCTION: LEGO1 0x100b8ac0
// FUNCTION: BETA10 0x10144bc3
void MxPresentationManager::StopPresenters()
{
	AUTOLOCK(m_criticalSection);
	MxPresenter* presenter;
	MxPresenterListCursor cursor(this->m_presenters);

	while (cursor.Next(presenter)) {
		presenter->EndAction();
	}
}

// FUNCTION: LEGO1 0x100b8bb0
MxTickleThread::MxTickleThread(MxCore* p_target, MxS32 p_frequencyMS)
{
	m_target = p_target;
	m_frequencyMS = p_frequencyMS;
}

// Match except for register allocation
// FUNCTION: LEGO1 0x100b8c90
MxResult MxTickleThread::Run()
{
	MxTimer* timer = Timer();
	MxS32 lastTickled = -m_frequencyMS;

	while (IsRunning()) {
		MxLong currentTime = timer->GetTime();

		if (currentTime < lastTickled) {
			lastTickled = -m_frequencyMS;
		}

		MxS32 timeRemainingMS = (m_frequencyMS - currentTime) + lastTickled;
		if (timeRemainingMS <= 0) {
			m_target->Tickle();
			timeRemainingMS = 0;
			lastTickled = currentTime;
		}

		Sleep(timeRemainingMS);
	}

	return MxThread::Run();
}
