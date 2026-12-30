#ifndef LEGOBITMAP_H
#define LEGOBITMAP_H

#include "mxbitmap.h"

// Bitmap that can use a header and image owned by someone else. Nothing uses it, and it is missing from the retail
// binary except for MxBitmap::VTable0x28, which was linked from here. The name of the class is not known.
// VTABLE: BETA10 0x101bb590
// SIZE 0x24
class LegoBitmap : public MxBitmap {
public:
	LegoBitmap();
	~LegoBitmap() override; // vtable+0x00

	// FUNCTION: BETA10 0x10061020
	MxResult ImportBitmap(MxBitmap* p_bitmap) override { return MxBitmap::ImportBitmap(p_bitmap); } // vtable+0x14

	// FUNCTION: BETA10 0x10060ff0
	MxResult ImportBitmapInfo(MxBITMAPINFO* p_info) override
	{
		return MxBitmap::ImportBitmapInfo(p_info);
	} // vtable+0x18

	virtual MxResult SetBuffers(MxBITMAPINFO* p_info, MxU8* p_data); // vtable+0x44

	// SYNTHETIC: BETA10 0x10061050
	// LegoBitmap::`scalar deleting destructor'

private:
	MxBool m_infoIsShared; // 0x20
	MxBool m_dataIsShared; // 0x21
};

#endif // LEGOBITMAP_H
