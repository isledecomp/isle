#ifndef MXDSACTION_H
#define MXDSACTION_H

#include "mxdsobject.h"
#include "realtime/vector3d.inl.h"
#include "mxgeometry/mxgeometry3d.h"
#include "mxtypes.h"

class MxOmni;

// VTABLE: LEGO1 0x100dc098
// VTABLE: BETA10 0x101c1b68
// SIZE 0x94
class MxDSAction : public MxDSObject {
public:
	enum {
		c_looping = 0x01,
		c_bit3 = 0x04,
		c_bit4 = 0x08,
		c_bit5 = 0x10,
		c_enabled = 0x20,
		c_bit7 = 0x40,
		c_world = 0x80,
		c_bit9 = 0x100,
		c_bit10 = 0x200,
		c_bit11 = 0x400,
	};

	MxDSAction();
	~MxDSAction() override;

	MxDSAction(MxDSAction& p_dsAction);
	void CopyFrom(MxDSAction& p_dsAction);
	MxDSAction& operator=(MxDSAction& p_dsAction);

	// FUNCTION: LEGO1 0x100ad940
	// FUNCTION: BETA10 0x1012bc50
	virtual MxLong GetDuration() { return m_duration; } // vtable+0x24

	// FUNCTION: LEGO1 0x100ad950
	// FUNCTION: BETA10 0x1012bc90
	virtual void SetDuration(MxLong p_duration) { m_duration = p_duration; } // vtable+0x28

	virtual MxDSAction* Clone();                    // vtable+0x2c
	virtual void MergeFrom(MxDSAction& p_dsAction); // vtable+0x30

	// FUNCTION: LEGO1 0x100ad960
	// FUNCTION: BETA10 0x1012bcc0
	virtual MxBool HasId(MxU32 p_objectId) { return m_objectId == p_objectId; } // vtable+0x34

	// FUNCTION: LEGO1 0x100ad980
	// FUNCTION: BETA10 0x1012bcf0
	const char* ClassName() const override // vtable+0x0c
	{
		// STRING: LEGO1 0x101013f4
		return "MxDSAction";
	}

	// FUNCTION: LEGO1 0x100ad990
	// FUNCTION: BETA10 0x1012bd10
	MxBool IsA(const char* p_name) const override // vtable+0x10
	{
		return !strcmp(p_name, MxDSAction::ClassName()) || MxDSObject::IsA(p_name);
	}

	undefined4 VTable0x14() override;                          // vtable+0x14
	MxU32 GetSizeOnDisk() override;                            // vtable+0x18
	void Deserialize(MxU8*& p_source, MxS16 p_flags) override; // vtable+0x1c

	// FUNCTION: LEGO1 0x100ada40
	// FUNCTION: BETA10 0x1012bdf0
	virtual void SetTimeStarted(MxLong p_timeStarted) { m_timeStarted = p_timeStarted; } // vtable+0x38

	// FUNCTION: LEGO1 0x100ada50
	// FUNCTION: BETA10 0x1012be20
	virtual MxLong GetTimeStarted() { return m_timeStarted; } // vtable+0x3c

	virtual MxLong GetElapsedTime(); // vtable+0x40

	void AppendExtra(MxU16 p_extraLength, const char* p_extraData);

	// FUNCTION: BETA10 0x1003a560
	void GetExtra(MxU16& p_extraLength, char*& p_extraData)
	{
		p_extraLength = m_extraLength;
		p_extraData = m_extraData;
	}

	// FUNCTION: BETA10 0x1003cf70
	MxU32 GetFlags() { return m_flags; }

	// FUNCTION: BETA10 0x1004daa0
	void SetFlags(MxU32 p_flags) { m_flags = p_flags; }

	char* GetExtraData() { return m_extraData; }
	MxU16 GetExtraLength() const { return m_extraLength; }

	// FUNCTION: BETA10 0x1005a560
	MxLong GetStartTime() const { return m_startTime; }

	// FUNCTION: BETA10 0x1012be80
	MxS32 GetLoopCount() { return m_loopCount; }

	// FUNCTION: BETA10 0x100f27f0
	void SetLoopCount(MxS32 p_loopCount) { m_loopCount = p_loopCount; }

	// FUNCTION: BETA10 0x1003db50
	const Vector3& GetLocation() { return m_location; }

	// FUNCTION: BETA10 0x1003db80
	const Vector3& GetDirection() { return m_direction; }

	// FUNCTION: BETA10 0x1003dbb0
	const Vector3& GetUp() { return m_up; }

	// FUNCTION: BETA10 0x100153b0
	void SetLocation(const Vector3& p_location) { m_location = p_location; }

	// FUNCTION: BETA10 0x100153f0
	void SetDirection(const Vector3& p_direction) { m_direction = p_direction; }

	// FUNCTION: BETA10 0x10015430
	void SetUp(const Vector3& p_up) { m_up = p_up; }

	// FUNCTION: BETA10 0x10132360
	MxCore* GetNotificationObject() { return m_notificationObject; }

	// FUNCTION: BETA10 0x100e9be0
	void SetNotificationObject(MxCore* p_notificationObject) { m_notificationObject = p_notificationObject; }

	// FUNCTION: BETA10 0x10132380
	MxCore* GetOrigin() { return m_origin; }

	// FUNCTION: BETA10 0x1004dad0
	void SetOrigin(MxCore* p_origin) { m_origin = p_origin; }

	MxBool IsLooping() const { return m_flags & c_looping; }
	MxBool IsBit3() const { return m_flags & c_bit3; }

	// SYNTHETIC: LEGO1 0x100ada60
	// SYNTHETIC: BETA10 0x1012be40
	// MxDSAction::`scalar deleting destructor'

protected:
	MxU32 m_sizeOnDisk;           // 0x2c
	MxU32 m_flags;                // 0x30
	MxLong m_startTime;           // 0x34
	MxLong m_duration;            // 0x38
	MxS32 m_loopCount;            // 0x3c
	Mx3DPointFloat m_location;    // 0x40
	Mx3DPointFloat m_direction;   // 0x54
	Mx3DPointFloat m_up;          // 0x68
	char* m_extraData;            // 0x7c
	MxU16 m_extraLength;          // 0x80
	MxCore* m_notificationObject; // 0x84
	undefined4 m_unk0x88;         // 0x88
	MxCore* m_origin;             // 0x8c
	MxLong m_timeStarted;         // 0x90
};

#endif // MXDSACTION_H
