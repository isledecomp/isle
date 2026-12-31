#include "legobitmap.h"

#include "decomp.h"
#include "legovideomanager.h"

DECOMP_SIZE_ASSERT(LegoBitmap, 0x24)

// FUNCTION: BETA10 0x10060d60
LegoBitmap::LegoBitmap()
{
	m_infoIsShared = FALSE;
	m_dataIsShared = FALSE;
}

// FUNCTION: BETA10 0x10060ddd
LegoBitmap::~LegoBitmap()
{
	if (m_info && !m_infoIsShared) {
		delete m_info;
	}

	if (m_data && !m_dataIsShared) {
		delete m_data;
	}

	m_info = NULL;
	m_data = NULL;
}

// FUNCTION: BETA10 0x10060ec9
MxResult LegoBitmap::SetBuffers(MxBITMAPINFO* p_info, MxU8* p_data)
{
	MxResult result = FAILURE;

	if (p_info && p_data) {
		m_info = p_info;
		m_infoIsShared = TRUE;
		m_data = p_data;
		m_dataIsShared = TRUE;
		m_bmiHeader = &m_info->m_bmiHeader;
		m_paletteData = m_info->m_bmiColors;
		result = SUCCESS;
	}

	return result;
}
