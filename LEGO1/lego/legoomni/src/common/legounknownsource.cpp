// The original links one more file here. Nothing in it is used, so the constants that every file with the vector and
// matrix headers has are all that is left of it.
#include "tgl/tglvector.h"

#include "realtime/matrix4d.inl.h"

#include "decomp_pad.h"
#include "mxtypes.h"

extern MxS32 g_partPresenterConfig1;

// The linker drops this, but still makes the relocation table longer by two bytes for each address in it. The original
// has that much more in functions nothing uses.
void UnknownDroppedReferences()
{
	DECOMP_PAD_T9(*(volatile MxS32*) & g_partPresenterConfig1 = 0)
	DECOMP_PAD_T9(*(volatile MxS32*) & g_partPresenterConfig1 = 0)
	DECOMP_PAD_T8(*(volatile MxS32*) & g_partPresenterConfig1 = 0)
	DECOMP_PAD_C9(*(volatile MxS32*) & g_partPresenterConfig1 = 0)
}
