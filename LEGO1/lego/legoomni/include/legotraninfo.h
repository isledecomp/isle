#ifndef LEGOTRANINFO_H
#define LEGOTRANINFO_H

#include "roi/legoroi.h"

#include "decomp.h"
#include "realtime/matrix4d.inl.h"
#include "realtime/vectorlength.inl.h"
#include "mxgeometry/mxmatrix.h"
#include "mxtypes.h"

struct AnimInfo;
class LegoAnimMMPresenter;
class MxPresenter;

// SIZE 0x78
struct LegoTranInfo {
	enum {
		c_bit1 = 0x01,
		c_bit2 = 0x02
	};

	// FUNCTION: BETA10 0x100495c0
	LegoTranInfo()
	{
		m_index = 0;
		m_roi = NULL;
		m_transform = NULL;
		m_unk0x10 = 0;
		m_location = -1;
		m_hasUserActor = FALSE;
		m_soundPresenters = NULL;
		m_soundDelays = NULL;
		m_presenter = NULL;
		m_enableSound = TRUE;
		m_localActors = TRUE;
		m_applyLocal2World = TRUE;
		m_flags = 0;
		m_viewMatrix.SetIdentity();
	}

	~LegoTranInfo() { delete m_transform; }

	AnimInfo* m_animInfo;             // 0x00
	MxU32 m_index;                    // 0x04
	LegoROI* m_roi;                   // 0x08
	MxMatrix* m_transform;            // 0x0c
	MxU8 m_unk0x10;                   // 0x10
	MxS16 m_location;                 // 0x12
	MxBool m_hasUserActor;            // 0x14
	MxBool m_enableSound;             // 0x15
	MxU32 m_objectId;                 // 0x18
	MxPresenter** m_soundPresenters;  // 0x1c
	MxLong* m_soundDelays;            // 0x20
	LegoAnimMMPresenter* m_presenter; // 0x24
	MxBool m_localActors;             // 0x28
	MxBool m_applyLocal2World;        // 0x29
	MxMatrix m_viewMatrix;            // 0x2c
	MxU32 m_flags;                    // 0x74
};

// SYNTHETIC: BETA10 0x10049460
// LegoTranInfo::`scalar deleting destructor'

#endif // LEGOTRANINFO_H
