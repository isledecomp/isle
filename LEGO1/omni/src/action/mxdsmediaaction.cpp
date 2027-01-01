#include "decomp_pad.h"
DECOMP_PAD(MxdsmediaactionFront, 0, 2, 5)

#include "mxdsmediaaction.h"

#include "mxdebug.h"
#include "mxdsanim.h"
#include "mxdsevent.h"
#include "mxdssound.h"
#include "mxdsstill.h"
#include "mxutilities.h"

DECOMP_PAD(Mxdsmediaaction, 1, 9, 2)

DECOMP_SIZE_ASSERT(MxDSMediaAction, 0xb8)
DECOMP_SIZE_ASSERT(MxDSAnim, 0xb8)
DECOMP_SIZE_ASSERT(MxDSSound, 0xc0)
DECOMP_SIZE_ASSERT(MxDSEvent, 0xb8)
DECOMP_SIZE_ASSERT(MxDSStill, 0xb8)

// FUNCTION: LEGO1 0x100c8b40
// FUNCTION: BETA10 0x1015c760
MxDSMediaAction::MxDSMediaAction()
{
	m_type = e_mediaAction;
	m_mediaSrcPath = NULL;
	m_unk0x9c.SetUnk0x00(0);
	m_unk0x9c.SetUnk0x04(0);
	m_framesPerSecond = 0;
	m_mediaFormat = 0;
	m_unk0xb4 = -1;
	m_paletteManagement = 1;
	m_sustainTime = 0;
}

// FUNCTION: LEGO1 0x100c8cf0
// FUNCTION: BETA10 0x1015c846
MxDSMediaAction::~MxDSMediaAction()
{
	delete[] m_mediaSrcPath;
}

DECOMP_PAD(MxdsmediaactionCopyFrom, 0, 9, 9)

// FUNCTION: LEGO1 0x100c8d60
// FUNCTION: BETA10 0x1015c8cc
void MxDSMediaAction::CopyFrom(MxDSMediaAction& p_dsMediaAction)
{
	CopyMediaSrcPath(p_dsMediaAction.m_mediaSrcPath);

	m_unk0x9c = p_dsMediaAction.m_unk0x9c;
	m_framesPerSecond = p_dsMediaAction.m_framesPerSecond;
	m_mediaFormat = p_dsMediaAction.m_mediaFormat;
	m_paletteManagement = p_dsMediaAction.m_paletteManagement;
	m_sustainTime = p_dsMediaAction.m_sustainTime;
}

// FUNCTION: BETA10 0x1015c959
MxDSMediaAction::MxDSMediaAction(MxDSMediaAction& p_dsMediaAction) : MxDSAction(p_dsMediaAction)
{
	CopyFrom(p_dsMediaAction);
}

DECOMP_PAD(MxdsmediaactionOperator, 1, 9, 1)

// FUNCTION: LEGO1 0x100c8dc0
// FUNCTION: BETA10 0x1015c9da
MxDSMediaAction& MxDSMediaAction::operator=(MxDSMediaAction& p_dsMediaAction)
{
	if (this == &p_dsMediaAction) {
		return *this;
	}

	MxDSAction::operator=(p_dsMediaAction);
	CopyFrom(p_dsMediaAction);
	return *this;
}

// FUNCTION: LEGO1 0x100c8df0
// FUNCTION: BETA10 0x1015ca21
MxDSAction* MxDSMediaAction::Clone()
{
	MxDSMediaAction* clone = new MxDSMediaAction();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100c8e80
// FUNCTION: BETA10 0x1015cacb
void MxDSMediaAction::CopyMediaSrcPath(const char* p_mediaSrcPath)
{
	if (m_mediaSrcPath == p_mediaSrcPath) {
		return;
	}

	delete[] m_mediaSrcPath;

	if (p_mediaSrcPath) {
		m_mediaSrcPath = new char[strlen(p_mediaSrcPath) + 1];
		if (m_mediaSrcPath) {
			strcpy(m_mediaSrcPath, p_mediaSrcPath);
		}
		else {
			MxTrace("MxDSMediaAction: name allocation failed: %s.\n", p_mediaSrcPath);
		}
	}
	else {
		m_mediaSrcPath = NULL;
	}
}

// FUNCTION: LEGO1 0x100c8f00
// FUNCTION: BETA10 0x1015cbf5
undefined4 MxDSMediaAction::VTable0x14()
{
	return MxDSAction::VTable0x14();
}

DECOMP_PAD(MxdsmediaactionGetSizeOnDisk, 0, 0, 1)

// FUNCTION: LEGO1 0x100c8f10
// FUNCTION: BETA10 0x1015cc13
MxU32 MxDSMediaAction::GetSizeOnDisk()
{
	MxU32 totalSizeOnDisk = MxDSAction::GetSizeOnDisk();

	if (m_mediaSrcPath) {
		totalSizeOnDisk += strlen(m_mediaSrcPath) + 1;
	}
	else {
		totalSizeOnDisk++;
	}

	totalSizeOnDisk += sizeof(undefined4);
	totalSizeOnDisk += sizeof(undefined4);
	totalSizeOnDisk += sizeof(MxS32);
	totalSizeOnDisk += sizeof(MxS32);
	totalSizeOnDisk += sizeof(MxS32);
	totalSizeOnDisk += sizeof(MxS32);

	m_sizeOnDisk = totalSizeOnDisk - MxDSAction::GetSizeOnDisk();
	return totalSizeOnDisk;
}

// FUNCTION: LEGO1 0x100c8f60
// FUNCTION: BETA10 0x1015cc93
void MxDSMediaAction::Deserialize(MxU8*& p_source, MxS16 p_flags)
{
	MxDSAction::Deserialize(p_source, p_flags);

	CopyMediaSrcPath((char*) p_source);
	p_source += strlen(m_mediaSrcPath) + 1;

	// clang-format off
	m_unk0x9c.SetUnk0x00(*(MxU32*) p_source);  p_source += sizeof(undefined4);
	m_unk0x9c.SetUnk0x04(*(MxU32*) p_source);  p_source += sizeof(undefined4);

	m_framesPerSecond   = *(MxS32*) p_source;  p_source += sizeof(MxS32);
	m_mediaFormat       = *(MxS32*) p_source;  p_source += sizeof(MxS32);
	m_paletteManagement = *(MxS32*) p_source;  p_source += sizeof(MxS32);
	m_sustainTime       = *(MxS32*) p_source;  p_source += sizeof(MxS32);
	// clang-format on
}

// FUNCTION: LEGO1 0x100c8ff0
// FUNCTION: BETA10 0x1015cd71
MxDSAnim::MxDSAnim()
{
	m_type = e_anim;
}

// FUNCTION: LEGO1 0x100c91a0
// FUNCTION: BETA10 0x1015cde9
MxDSAnim::~MxDSAnim()
{
}

// FUNCTION: LEGO1 0x100c91f0
// FUNCTION: BETA10 0x1015ce51
void MxDSAnim::CopyFrom(MxDSAnim& p_dsAnim)
{
}

// FUNCTION: BETA10 0x1015ce69
MxDSAnim::MxDSAnim(MxDSAnim& p_dsAnim) : MxDSMediaAction(p_dsAnim)
{
	CopyFrom(p_dsAnim);
}

DECOMP_PAD(MxdsmediaactionOperator2, 1, 8, 8)

// FUNCTION: LEGO1 0x100c9200
// FUNCTION: BETA10 0x1015ceea
MxDSAnim& MxDSAnim::operator=(MxDSAnim& p_dsAnim)
{
	if (&p_dsAnim == this) {
		return *this;
	}

	MxDSMediaAction::operator=(p_dsAnim);
	CopyFrom(p_dsAnim);
	return *this;
}

// FUNCTION: LEGO1 0x100c9230
// FUNCTION: BETA10 0x1015cf31
MxDSAction* MxDSAnim::Clone()
{
	MxDSAnim* clone = new MxDSAnim();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100c92c0
// FUNCTION: BETA10 0x1015cfdb
MxDSSound::MxDSSound()
{
	m_type = e_sound;
	m_volume = 0x4f;
}

// FUNCTION: LEGO1 0x100c9470
// FUNCTION: BETA10 0x1015d060
MxDSSound::~MxDSSound()
{
}

// FUNCTION: LEGO1 0x100c94c0
// FUNCTION: BETA10 0x1015d0c8
void MxDSSound::CopyFrom(MxDSSound& p_dsSound)
{
	m_type = p_dsSound.m_type;
	m_volume = p_dsSound.m_volume;
}

// FUNCTION: BETA10 0x1015d100
MxDSSound::MxDSSound(MxDSSound& p_dsSound) : MxDSMediaAction(p_dsSound)
{
	CopyFrom(p_dsSound);
}

// FUNCTION: LEGO1 0x100c94e0
// FUNCTION: BETA10 0x1015d181
MxDSSound& MxDSSound::operator=(MxDSSound& p_dsSound)
{
	if (this == &p_dsSound) {
		return *this;
	}

	MxDSMediaAction::operator=(p_dsSound);
	CopyFrom(p_dsSound);
	return *this;
}

// FUNCTION: LEGO1 0x100c9510
// FUNCTION: BETA10 0x1015d1c8
MxDSAction* MxDSSound::Clone()
{
	MxDSSound* clone = new MxDSSound();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100c95a0
// FUNCTION: BETA10 0x1015d272
void MxDSSound::Deserialize(MxU8*& p_source, MxS16 p_flags)
{
	MxDSMediaAction::Deserialize(p_source, p_flags);
	m_volume = *(MxS32*) p_source;
	p_source += sizeof(m_volume);
}

// FUNCTION: LEGO1 0x100c95d0
// FUNCTION: BETA10 0x1015d2b0
MxU32 MxDSSound::GetSizeOnDisk()
{
	MxU32 totalSizeOnDisk = MxDSMediaAction::GetSizeOnDisk();
	totalSizeOnDisk += sizeof(m_volume);

	m_sizeOnDisk = sizeof(m_volume);
	return totalSizeOnDisk;
}

// FUNCTION: LEGO1 0x100c95f0
// FUNCTION: BETA10 0x1015d2e5
MxDSEvent::MxDSEvent()
{
	m_type = e_event;
}

// FUNCTION: LEGO1 0x100c97a0
// FUNCTION: BETA10 0x1015d35d
MxDSEvent::~MxDSEvent()
{
}

// FUNCTION: LEGO1 0x100c97f0
// FUNCTION: BETA10 0x1015d3c5
void MxDSEvent::CopyFrom(MxDSEvent& p_dsEvent)
{
}

// FUNCTION: BETA10 0x1015d3dd
MxDSEvent::MxDSEvent(MxDSEvent& p_dsEvent) : MxDSMediaAction(p_dsEvent)
{
	CopyFrom(p_dsEvent);
}

// FUNCTION: LEGO1 0x100c9800
// FUNCTION: BETA10 0x1015d45e
MxDSEvent& MxDSEvent::operator=(MxDSEvent& p_dsEvent)
{
	if (this == &p_dsEvent) {
		return *this;
	}

	MxDSMediaAction::operator=(p_dsEvent);
	CopyFrom(p_dsEvent);
	return *this;
}

// FUNCTION: LEGO1 0x100c9830
// FUNCTION: BETA10 0x1015d4a5
MxDSAction* MxDSEvent::Clone()
{
	MxDSEvent* clone = new MxDSEvent();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100c98c0
// FUNCTION: BETA10 0x1015d54f
MxDSStill::MxDSStill()
{
	m_type = e_still;
}

// FUNCTION: LEGO1 0x100c9a70
// FUNCTION: BETA10 0x1015d5c7
MxDSStill::~MxDSStill()
{
}

// FUNCTION: LEGO1 0x100c9ac0
// FUNCTION: BETA10 0x1015d62f
void MxDSStill::CopyFrom(MxDSStill& p_dsStill)
{
}

// FUNCTION: BETA10 0x1015d647
MxDSStill::MxDSStill(MxDSStill& p_dsStill) : MxDSMediaAction(p_dsStill)
{
	CopyFrom(p_dsStill);
}

// FUNCTION: LEGO1 0x100c9ad0
// FUNCTION: BETA10 0x1015d6c8
MxDSStill& MxDSStill::operator=(MxDSStill& p_dsStill)
{
	if (this == &p_dsStill) {
		return *this;
	}

	MxDSMediaAction::operator=(p_dsStill);
	CopyFrom(p_dsStill);
	return *this;
}

DECOMP_PAD(MxdsmediaactionClone, 1, 5, 9)

// FUNCTION: LEGO1 0x100c9b00
// FUNCTION: BETA10 0x1015d70f
MxDSAction* MxDSStill::Clone()
{
	MxDSStill* clone = new MxDSStill();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

DECOMP_SIZE_ASSERT(MxDSStill, 0xb8)

DECOMP_PAD(MxdsmediaactionEnd, 7, 8, 5)
