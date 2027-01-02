#include "decomp_pad.h"
DECOMP_PAD(MxdsmultiactionPrologue, 0, 8, 1)

#include "mxdsmultiaction.h"

#include "mxdebug.h"
#include "mxdsmediaaction.h"
#include "mxdsparallelaction.h"
#include "mxdsselectaction.h"
#include "mxdsserialaction.h"
#include "mxmisc.h"
#include "mxtimer.h"
#include "mxvariabletable.h"

#include <assert.h>

DECOMP_PAD(Mxdsmultiaction, 1, 2, 5)

DECOMP_SIZE_ASSERT(MxDSMultiAction, 0x9c)
DECOMP_SIZE_ASSERT(MxDSActionList, 0x1c);
DECOMP_SIZE_ASSERT(MxDSActionListCursor, 0x10);
DECOMP_SIZE_ASSERT(MxDSSerialAction, 0xa8)
DECOMP_SIZE_ASSERT(MxDSParallelAction, 0x9c)
DECOMP_SIZE_ASSERT(MxDSSelectAction, 0xb0)
DECOMP_SIZE_ASSERT(MxStringList, 0x18)
DECOMP_SIZE_ASSERT(MxStringListCursor, 0x10)
DECOMP_SIZE_ASSERT(MxListEntry<MxString>, 0x18)

// FUNCTION: LEGO1 0x100c9b90
// FUNCTION: BETA10 0x10159410
MxDSMultiAction::MxDSMultiAction()
{
	m_type = e_multiAction;
	m_actionList = new MxDSActionList;
	assert(m_actionList);
	m_actionList->SetDestroy(MxDSActionList::Destroy);
}

// FUNCTION: LEGO1 0x100ca060
// FUNCTION: BETA10 0x10159518
MxDSMultiAction::~MxDSMultiAction()
{
	delete m_actionList;
}

// FUNCTION: LEGO1 0x100ca0d0
// FUNCTION: BETA10 0x101595ad
void MxDSMultiAction::CopyFrom(MxDSMultiAction& p_dsMultiAction)
{
	m_actionList->DeleteAll();

	MxDSActionListCursor cursor(p_dsMultiAction.m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		m_actionList->Append(action->Clone());
	}
}

// FUNCTION: BETA10 0x10159660
MxDSMultiAction::MxDSMultiAction(MxDSMultiAction& p_dsMultiAction) : MxDSAction(p_dsMultiAction)
{
	CopyFrom(p_dsMultiAction);
}

// FUNCTION: LEGO1 0x100ca260
// FUNCTION: BETA10 0x101596e1
MxDSMultiAction& MxDSMultiAction::operator=(MxDSMultiAction& p_dsMultiAction)
{
	if (this == &p_dsMultiAction) {
		return *this;
	}

	MxDSAction::operator=(p_dsMultiAction);
	CopyFrom(p_dsMultiAction);
	return *this;
}

// FUNCTION: LEGO1 0x100ca290
// FUNCTION: BETA10 0x10159728
void MxDSMultiAction::SetTimeStarted(MxLong p_timeStarted)
{
	MxDSAction::SetTimeStarted(p_timeStarted);

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		action->SetTimeStarted(p_timeStarted);
	}
}

// FUNCTION: LEGO1 0x100ca370
// FUNCTION: BETA10 0x101597ce
void MxDSMultiAction::MergeFrom(MxDSAction& p_dsMultiAction)
{
	MxDSAction::MergeFrom(p_dsMultiAction);

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		action->MergeFrom(p_dsMultiAction);
	}
}

// FUNCTION: LEGO1 0x100ca450
// FUNCTION: BETA10 0x10159874
MxBool MxDSMultiAction::HasId(MxU32 p_objectId)
{
	if (MxDSAction::HasId(p_objectId)) {
		return TRUE;
	}

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		if (action->HasId(p_objectId)) {
			return TRUE;
		}
	}

	return FALSE;
}

// FUNCTION: LEGO1 0x100ca550
// FUNCTION: BETA10 0x10159959
MxDSAction* MxDSMultiAction::Clone()
{
	MxDSMultiAction* clone = new MxDSMultiAction();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100ca5e0
// FUNCTION: BETA10 0x10159a03
undefined4 MxDSMultiAction::VTable0x14()
{
	undefined4 result = MxDSAction::VTable0x14();

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		result += action->VTable0x14();
	}

	return result;
}

// FUNCTION: LEGO1 0x100ca6c0
// FUNCTION: BETA10 0x10159aaf
MxU32 MxDSMultiAction::GetSizeOnDisk()
{
	MxU32 totalSizeOnDisk = MxDSAction::GetSizeOnDisk();
	totalSizeOnDisk += 12;
	totalSizeOnDisk += 4;

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		totalSizeOnDisk += action->GetSizeOnDisk();
	}

	m_sizeOnDisk = totalSizeOnDisk - MxDSAction::GetSizeOnDisk();

	return totalSizeOnDisk;
}

// FUNCTION: LEGO1 0x100ca7b0
// FUNCTION: BETA10 0x10159b79
void MxDSMultiAction::Deserialize(MxU8*& p_source, MxS16 p_flags)
{
	MxDSAction* action = NULL;
	MxDSAction::Deserialize(p_source, p_flags);

	MxU32 extraFlag = *(MxU32*) (p_source + 4) & 1;
	p_source += 12;

	MxU32 count = *(MxU32*) p_source;
	p_source += sizeof(count);

	if (count) {
		while (count--) {
			MxU32 extraFlag = *(MxU32*) (p_source + 4) & 1;
			p_source += 8;

			action = (MxDSAction*) DeserializeDSObjectDispatch(p_source, p_flags);
			p_source += extraFlag;

			m_actionList->Append(action);
		}
	}

	p_source += extraFlag;
}

// FUNCTION: LEGO1 0x100ca8c0
// FUNCTION: BETA10 0x10159c37
void MxDSMultiAction::SetAtomId(MxAtomId p_atomId)
{
	MxDSAction::SetAtomId(p_atomId);

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;
	while (cursor.Next(action)) {
		action->SetAtomId(p_atomId);
	}
}

// FUNCTION: LEGO1 0x100ca9d0
// FUNCTION: BETA10 0x10159cf3
MxDSSerialAction::MxDSSerialAction()
{
	m_type = e_serialAction;
	m_cursor = new MxDSActionListCursor(m_actionList);
	m_unk0xa0 = 0;
}

// FUNCTION: LEGO1 0x100cac10
// FUNCTION: BETA10 0x10159dd1
MxDSSerialAction::~MxDSSerialAction()
{
	delete m_cursor;
	m_cursor = NULL;
}

// FUNCTION: LEGO1 0x100cac90
// FUNCTION: BETA10 0x10159e73
void MxDSSerialAction::CopyFrom(MxDSSerialAction& p_dsSerialAction)
{
	if (p_dsSerialAction.m_cursor->HasMatch() || p_dsSerialAction.m_unk0xa0) {
		MxTrace("copying a serialAction while someone is traversing it's list\n");
	}
}

// FUNCTION: BETA10 0x10159ec2
MxDSSerialAction::MxDSSerialAction(MxDSSerialAction& p_dsSerialAction) : MxDSMultiAction(p_dsSerialAction)
{
	CopyFrom(p_dsSerialAction);
}

DECOMP_PAD(MxdsmultiactionOperator, 2, 5, 0)

// FUNCTION: LEGO1 0x100caca0
// FUNCTION: BETA10 0x10159f43
MxDSSerialAction& MxDSSerialAction::operator=(MxDSSerialAction& p_dsSerialAction)
{
	if (this == &p_dsSerialAction) {
		return *this;
	}

	MxDSMultiAction::operator=(p_dsSerialAction);
	CopyFrom(p_dsSerialAction);
	return *this;
}

// FUNCTION: LEGO1 0x100cacd0
// FUNCTION: BETA10 0x10159f8a
MxDSAction* MxDSSerialAction::Clone()
{
	MxDSSerialAction* clone = new MxDSSerialAction();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

DECOMP_PAD(MxdsmultiactionGetDuration, 0, 0, 4)

// FUNCTION: LEGO1 0x100cad60
// FUNCTION: BETA10 0x1015a034
MxLong MxDSSerialAction::GetDuration()
{
	if (m_duration) {
		return m_duration;
	}

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;

	while (cursor.Next(action)) {
		if (action) {
			m_duration += action->GetDuration() + action->GetStartTime();

			if (action->IsA("MxDSMediaAction")) {
				MxLong sustainTime = ((MxDSMediaAction*) action)->GetSustainTime();

				if (sustainTime && sustainTime != -1) {
					m_duration += sustainTime;
				}
			}
		}
	}

	return m_duration;
}

// FUNCTION: LEGO1 0x100cae80
// FUNCTION: BETA10 0x1015a14d
MxDSParallelAction::MxDSParallelAction()
{
	m_type = e_parallelAction;
}

// FUNCTION: LEGO1 0x100cb040
// FUNCTION: BETA10 0x1015a1c5
MxDSParallelAction::~MxDSParallelAction()
{
}

// FUNCTION: LEGO1 0x100cb090
// FUNCTION: BETA10 0x1015a22d
void MxDSParallelAction::CopyFrom(MxDSParallelAction& p_dsParallelAction)
{
}

// FUNCTION: BETA10 0x1015a245
MxDSParallelAction::MxDSParallelAction(MxDSParallelAction& p_dsParallelAction) : MxDSMultiAction(p_dsParallelAction)
{
	CopyFrom(p_dsParallelAction);
}

// FUNCTION: LEGO1 0x100cb0a0
// FUNCTION: BETA10 0x1015a2c6
MxDSParallelAction& MxDSParallelAction::operator=(MxDSParallelAction& p_dsParallelAction)
{
	if (this == &p_dsParallelAction) {
		return *this;
	}

	MxDSMultiAction::operator=(p_dsParallelAction);
	CopyFrom(p_dsParallelAction);
	return *this;
}

// FUNCTION: LEGO1 0x100cb0d0
// FUNCTION: BETA10 0x1015a30d
MxDSAction* MxDSParallelAction::Clone()
{
	MxDSParallelAction* clone = new MxDSParallelAction();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100cb160
// FUNCTION: BETA10 0x1015a3b7
MxLong MxDSParallelAction::GetDuration()
{
	if (m_duration) {
		return m_duration;
	}

	MxDSActionListCursor cursor(m_actionList);
	MxDSAction* action;

	while (cursor.Next(action)) {
		if (action) {
			MxLong duration = action->GetDuration();

			if (duration != -1) {
				duration += action->GetStartTime();

				if (action->IsA("MxDSMediaAction")) {
					MxLong sustainTime = ((MxDSMediaAction*) action)->GetSustainTime();

					if (sustainTime == -1) {
						duration = -1;
					}
					else if (sustainTime) {
						duration += sustainTime;
					}
				}
			}

			if (duration == -1) {
				m_duration = -1;
				break;
			}
			else if (m_duration < duration) {
				m_duration = duration;
			}
		}
	}

	if (m_flags & c_bit3) {
		m_duration *= m_loopCount;
	}

	return m_duration;
}

// FUNCTION: LEGO1 0x100cb2b0
// FUNCTION: BETA10 0x1015a515
MxDSSelectAction::MxDSSelectAction()
{
	m_type = e_selectAction;
	m_choiceList = new MxStringList;
}

// FUNCTION: LEGO1 0x100cb8d0
// FUNCTION: BETA10 0x1015a5fd
MxDSSelectAction::~MxDSSelectAction()
{
	delete m_choiceList;
}

// FUNCTION: LEGO1 0x100cb950
// FUNCTION: BETA10 0x1015a6ae
void MxDSSelectAction::CopyFrom(MxDSSelectAction& p_dsSelectAction)
{
	m_variableName = p_dsSelectAction.m_variableName;

	m_choiceList->DeleteAll();

	MxStringListCursor cursor(p_dsSelectAction.m_choiceList);
	MxString string;
	while (cursor.Next(string)) {
		m_choiceList->Append(string);
	}
}

// FUNCTION: BETA10 0x1015a7ad
MxDSSelectAction::MxDSSelectAction(MxDSSelectAction& p_dsSelectAction) : MxDSParallelAction(p_dsSelectAction)
{
	CopyFrom(p_dsSelectAction);
}

// FUNCTION: LEGO1 0x100cbd50
// FUNCTION: BETA10 0x1015a84f
MxDSSelectAction& MxDSSelectAction::operator=(MxDSSelectAction& p_dsSelectAction)
{
	if (this != &p_dsSelectAction) {
		MxDSParallelAction::operator=(p_dsSelectAction);
		CopyFrom(p_dsSelectAction);
	}
	return *this;
}

DECOMP_PAD(MxdsmultiactionClone, 1, 4, 6)

// FUNCTION: LEGO1 0x100cbd80
// FUNCTION: BETA10 0x1015a88e
MxDSAction* MxDSSelectAction::Clone()
{
	MxDSSelectAction* clone = new MxDSSelectAction();

	if (clone) {
		*clone = *this;
	}

	return clone;
}

// FUNCTION: LEGO1 0x100cbe10
// FUNCTION: BETA10 0x1015a938
MxU32 MxDSSelectAction::GetSizeOnDisk()
{
	MxU32 totalSizeOnDisk = MxDSParallelAction::GetSizeOnDisk();

	totalSizeOnDisk += strlen(m_variableName.GetData()) + 1;

	MxStringListCursor cursor(m_choiceList);
	MxString string;
	while (cursor.Next(string)) {
		totalSizeOnDisk += strlen(string.GetData()) + 1;
	}

	// Note: unlike the other classes, MxDSSelectAction does not have its own
	// sizeOnDisk member. Instead, it overrides the one from MxDSMultiAction.
	m_sizeOnDisk = totalSizeOnDisk;

	return totalSizeOnDisk;
}

DECOMP_PAD(MxdsmultiactionDeserialize, 1, 3, 9)

// FUNCTION: LEGO1 0x100cbf60
// FUNCTION: BETA10 0x1015aa30
void MxDSSelectAction::Deserialize(MxU8*& p_source, MxS16 p_flags)
{
	MxDSAction* action = NULL;
	MxString string;
	MxS32 index;
	MxDSAction::Deserialize(p_source, p_flags);

	MxU32 extraFlag = *(MxU32*) (p_source + 4) & 1;
	p_source += 12;

	m_variableName = (char*) p_source;

	if (strnicmp(m_variableName.GetData(), "RANDOM_", strlen("RANDOM_")) != 0) {
		string = VariableTable()->GetVariable((char*) p_source);
	}
	else {
		char buffer[10];
		MxS16 value = atoi(&m_variableName.GetData()[strlen("RANDOM_")]);

		srand(Timer()->GetTime());
		MxS16 random = rand() % value;
		string = _itoa(random, buffer, 10);
	}

	p_source += strlen((char*) p_source) + 1;

	MxU32 count = *(MxU32*) p_source;
	p_source += sizeof(MxU32);

	if (count) {
		index = -1;
		m_choiceList->DeleteAll();

		MxS32 i;
		for (i = 0; i < count; i++) {
			if (!strcmp(string.GetData(), (char*) p_source)) {
				index = i;
			}

			m_choiceList->Append((char*) p_source);
			p_source += strlen((char*) p_source) + 1;
		}

		for (i = 0; i < count; i++) {
			MxU32 extraFlag = *(MxU32*) (p_source + 4) & 1;
			p_source += 8;

			action = (MxDSAction*) DeserializeDSObjectDispatch(p_source, p_flags);

			if (index == i) {
				m_actionList->Append(action);
			}
			else {
				delete action;
			}

			p_source += extraFlag;
		}
	}

	p_source += extraFlag;
}

DECOMP_PAD(MxdsmultiactionEnd, 4, 4, 6)
