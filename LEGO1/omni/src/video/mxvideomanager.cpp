#include "mxvideomanager.h"

#include "decomp.h"
#include "mxautolock.h"
#include "mxdisplaysurface.h"
#include "mxmain.h"
#include "mxmisc.h"
#include "mxpalette.h"
#include "mxpresenter.h"
#include "mxregion.h"
#include "mxticklemanager.h"
#include "mxticklethread.h"
#include "mxvideoparam.h"
#include "mxvideoparamflags.h"

#include <stdlib.h>
#include <string.h>

DECOMP_SIZE_ASSERT(MxVideoManager, 0x64)
DECOMP_SIZE_ASSERT(MxVideoParamFlags, 0x02)
DECOMP_SIZE_ASSERT(MxVideoParam, 0x24)

// FUNCTION: LEGO1 0x100be1f0
// STUB: BETA10 0x1012ca40
MxVideoManager::MxVideoManager()
{
	Init();
}

// FUNCTION: LEGO1 0x100be270
// FUNCTION: BETA10 0x1012dde0
void MxVideoManager::UpdateView(MxU32 p_x, MxU32 p_y, MxU32 p_width, MxU32 p_height)
{
}

// FUNCTION: LEGO1 0x100be2a0
// FUNCTION: BETA10 0x1012cad8
MxVideoManager::~MxVideoManager()
{
	Destroy(TRUE);
}

// FUNCTION: LEGO1 0x100be320
// FUNCTION: BETA10 0x1012cb66
MxResult MxVideoManager::Init()
{
	m_pDirectDraw = NULL;
	m_pDirect3D = NULL;
	m_displaySurface = NULL;
	m_region = NULL;
	m_videoParam.SetPalette(NULL);
	m_created = FALSE;
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100be340
// FUNCTION: BETA10 0x1012cbca
void MxVideoManager::Destroy(MxBool p_fromDestructor)
{
	if (m_thread) {
		m_thread->Terminate();
		delete m_thread;
	}
	else {
		TickleManager()->UnregisterClient(this);
	}

	ENTER(m_criticalSection);

	if (m_displaySurface) {
		delete m_displaySurface;
	}

	if (m_region) {
		delete m_region;
	}

	if (m_videoParam.GetPalette()) {
		delete m_videoParam.GetPalette();
	}

	if (m_created) {
		if (m_pDirectDraw) {
			m_pDirectDraw->Release();
		}
		if (m_pDirect3D) {
			m_pDirect3D->Release();
		}
	}

	Init();
	m_criticalSection.Leave();

	if (!p_fromDestructor) {
		MxPresentationManager::Destroy();
	}
}

// FUNCTION: LEGO1 0x100be3e0
// FUNCTION: BETA10 0x1012cdaa
void MxVideoManager::UpdateRegion()
{
	if (m_region->IsEmpty() == FALSE) {
		MxRect32 rect(m_region->GetBoundingRect());
		rect &= m_videoParam.GetRect();

		m_displaySurface
			->Display(rect.GetLeft(), rect.GetTop(), rect.GetLeft(), rect.GetTop(), rect.GetWidth(), rect.GetHeight());
	}
}

// FUNCTION: LEGO1 0x100be440
// FUNCTION: BETA10 0x1012ce5e
void MxVideoManager::SortPresenterList()
{
	if (m_presenters->GetNumElements() <= 1) {
		return;
	}

	MxPresenterListCursor a(m_presenters);
	MxPresenterListCursor b(m_presenters);
	MxU32 count = m_presenters->GetNumElements() - 1;
	MxBool finished;

	if (count != 0) {
		do {
			a.Reset();
			b.Head();

			finished = TRUE;
			for (MxU32 i = count; i != 0; i--) {
				MxPresenter *presenterA, *presenterB;

				a.Next(presenterA);
				b.Next(presenterB);

				if (presenterA->GetDisplayZ() < presenterB->GetDisplayZ()) {
					a.SetValue(presenterB);
					b.SetValue(presenterA);
					finished = FALSE;
				}
			}
		} while (!finished && --count != 0);
	}
}

// FUNCTION: LEGO1 0x100be600
// STUB: BETA10 0x1012cfbc
MxResult MxVideoManager::VTable0x28(
	MxVideoParam& p_videoParam,
	LPDIRECTDRAW p_pDirectDraw,
	LPDIRECT3D2 p_pDirect3D,
	LPDIRECTDRAWSURFACE p_ddSurface1,
	LPDIRECTDRAWSURFACE p_ddSurface2,
	LPDIRECTDRAWCLIPPER p_ddClipper,
	MxU32 p_frequencyMS,
	MxBool p_createThread
)
{
	MxBool locked = FALSE;
	MxResult status = FAILURE;

	m_created = FALSE;

	if (MxPresentationManager::Create() != SUCCESS) {
		goto done;
	}

	ENTER(m_criticalSection);
	locked = TRUE;

	m_videoParam = p_videoParam;
	m_region = new MxRegion();

	if (!m_region) {
		goto done;
	}

	m_pDirectDraw = p_pDirectDraw;
	m_pDirect3D = p_pDirect3D;

	MxPalette* palette;
	if (p_videoParam.GetPalette() == NULL) {
		palette = new MxPalette();
		m_videoParam.SetPalette(palette);

		if (!palette) {
			goto done;
		}
	}
	else {
		palette = p_videoParam.GetPalette()->Clone();
		m_videoParam.SetPalette(palette);

		if (!palette) {
			goto done;
		}
	}

	m_displaySurface = new MxDisplaySurface();
	if (m_displaySurface && m_displaySurface->Init(m_videoParam, p_ddSurface1, p_ddSurface2, p_ddClipper) == SUCCESS) {
		m_displaySurface->SetPalette(m_videoParam.GetPalette());

		if (p_createThread) {
			m_thread = new MxTickleThread(this, p_frequencyMS);

			if (!m_thread || m_thread->Start(0, 0) != SUCCESS) {
				goto done;
			}
		}
		else {
			TickleManager()->RegisterClient(this, p_frequencyMS);
		}

		status = SUCCESS;
	}

done:
	if (status != SUCCESS) {
		Destroy();
	}

	if (locked) {
		m_criticalSection.Leave();
	}

	return status;
}

// FUNCTION: LEGO1 0x100be820
// STUB: BETA10 0x1012d3f1
MxResult MxVideoManager::Create(MxVideoParam& p_videoParam, MxU32 p_frequencyMS, MxBool p_createThread)
{
	MxBool locked = FALSE;
	MxResult status = FAILURE;

	m_created = TRUE;

	if (MxPresentationManager::Create() != SUCCESS) {
		goto done;
	}

	ENTER(m_criticalSection);
	locked = TRUE;

	m_videoParam = p_videoParam;
	m_region = new MxRegion();

	if (!m_region) {
		goto done;
	}

	if (DirectDrawCreate(NULL, &m_pDirectDraw, NULL) != DD_OK) {
		goto done;
	}

	if (m_pDirectDraw->SetCooperativeLevel(MxOmni::GetInstance()->GetWindowHandle(), DDSCL_NORMAL) != DD_OK) {
		goto done;
	}

	MxPalette* palette;
	if (p_videoParam.GetPalette() == NULL) {
		palette = new MxPalette();
		m_videoParam.SetPalette(palette);

		if (!palette) {
			goto done;
		}
	}
	else {
		palette = p_videoParam.GetPalette()->Clone();
		m_videoParam.SetPalette(palette);

		if (!palette) {
			goto done;
		}
	}

	m_displaySurface = new MxDisplaySurface();
	if (m_displaySurface && m_displaySurface->Create(m_videoParam) == SUCCESS) {
		m_displaySurface->SetPalette(m_videoParam.GetPalette());

		if (p_createThread) {
			m_thread = new MxTickleThread(this, p_frequencyMS);

			if (!m_thread || m_thread->Start(0, 0) != SUCCESS) {
				goto done;
			}
		}
		else {
			TickleManager()->RegisterClient(this, p_frequencyMS);
		}

		status = SUCCESS;
	}

done:
	if (status != SUCCESS) {
		Destroy();
	}

	if (locked) {
		m_criticalSection.Leave();
	}

	return status;
}

// FUNCTION: LEGO1 0x100bea50
// FUNCTION: BETA10 0x1012d85f
void MxVideoManager::Destroy()
{
	Destroy(FALSE);
}

// FUNCTION: LEGO1 0x100bea60
// FUNCTION: BETA10 0x1012d87f
void MxVideoManager::InvalidateRect(MxRect32& p_rect)
{
	ENTER(m_criticalSection);

	if (m_region) {
		m_region->AddRect(p_rect);
	}

	m_criticalSection.Leave();
}

// FUNCTION: LEGO1 0x100bea90
// FUNCTION: BETA10 0x1012d8e3
MxResult MxVideoManager::Tickle()
{
	AUTOLOCK(m_criticalSection);

	SortPresenterList();

	MxPresenter* presenter;
	MxPresenterListCursor cursor(m_presenters);

	while (cursor.Next(presenter)) {
		presenter->Tickle();
	}

	cursor.Reset();

	while (cursor.Next(presenter)) {
		presenter->PutData();
	}

	UpdateRegion();
	m_region->Reset();

	return SUCCESS;
}

// FUNCTION: LEGO1 0x100bebe0
// FUNCTION: BETA10 0x1012da05
MxResult MxVideoManager::RealizePalette(MxPalette* p_palette)
{
	PALETTEENTRY paletteEntries[256];

	ENTER(m_criticalSection);

	if (p_palette && m_videoParam.GetPalette()) {
		p_palette->GetEntries(paletteEntries);
		m_videoParam.GetPalette()->SetEntries(paletteEntries);
		m_displaySurface->SetPalette(m_videoParam.GetPalette());
	}

	m_criticalSection.Leave();
	return SUCCESS;
}

// FUNCTION: LEGO1 0x100bec40
// FUNCTION: BETA10 0x1012dadb
MxVideoParamFlags::MxVideoParamFlags()
{
	m_flags1.m_bit0 = FALSE; // FullScreen
	m_flags1.m_bit1 = FALSE; // FlipSurfaces
	m_flags1.m_bit2 = FALSE; // BackBuffers
	m_flags1.m_bit3 = FALSE;
	m_flags1.m_bit4 = FALSE;
	m_flags1.m_bit5 = FALSE; // 16Bit
	m_flags1.m_bit6 = TRUE;  // WideViewAngle
	m_flags1.m_bit7 = TRUE;

	m_flags2.m_bit1 = TRUE;
}

// FUNCTION: LEGO1 0x100bec70
// FUNCTION: BETA10 0x1012db3e
MxVideoParam::MxVideoParam()
{
	m_rect = MxRect32(0, 0, 640, 480);
	m_palette = NULL;
	m_backBuffers = 0;
	m_unk0x1c = 0;
	m_deviceId = NULL;
}

// FUNCTION: LEGO1 0x100beca0
// FUNCTION: BETA10 0x1012dbb1
MxVideoParam::MxVideoParam(MxRect32& p_rect, MxPalette* p_palette, MxULong p_backBuffers, MxVideoParamFlags& p_flags)
{
	m_rect = p_rect;
	m_palette = p_palette;
	m_backBuffers = p_backBuffers;
	m_flags = p_flags;
	m_unk0x1c = 0;
	m_deviceId = NULL;
}

// FUNCTION: LEGO1 0x100becf0
// FUNCTION: BETA10 0x1012dc1e
MxVideoParam::MxVideoParam(MxVideoParam& p_videoParam)
{
	m_rect = p_videoParam.m_rect;
	m_palette = p_videoParam.m_palette;
	m_backBuffers = p_videoParam.m_backBuffers;
	m_flags = p_videoParam.m_flags;
	m_unk0x1c = p_videoParam.m_unk0x1c;
	m_deviceId = NULL;
	SetDeviceName(p_videoParam.m_deviceId);
}

// FUNCTION: LEGO1 0x100bed50
// FUNCTION: BETA10 0x1012dca3
MxVideoParam::~MxVideoParam()
{
	if (m_deviceId != NULL) {
		delete[] m_deviceId;
	}
}

// FUNCTION: LEGO1 0x100bed70
// FUNCTION: BETA10 0x1012dce1
void MxVideoParam::SetDeviceName(char* p_deviceId)
{
	if (m_deviceId != NULL) {
		delete[] m_deviceId;
	}

	if (p_deviceId != NULL) {
		m_deviceId = new char[strlen(p_deviceId) + 1];

		if (m_deviceId != NULL) {
			strcpy(m_deviceId, p_deviceId);
		}
	}
	else {
		m_deviceId = NULL;
	}
}

// FUNCTION: LEGO1 0x100bede0
// FUNCTION: BETA10 0x1012dd76
MxVideoParam& MxVideoParam::operator=(const MxVideoParam& p_videoParam)
{
	m_rect = p_videoParam.m_rect;
	m_palette = p_videoParam.m_palette;
	m_backBuffers = p_videoParam.m_backBuffers;
	m_flags = p_videoParam.m_flags;
	m_unk0x1c = p_videoParam.m_unk0x1c;
	SetDeviceName(p_videoParam.m_deviceId);

	return *this;
}
