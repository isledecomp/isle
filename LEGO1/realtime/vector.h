#ifndef VECTOR_H
#define VECTOR_H

#include "compat.h"
#include "decomp_pad.h"

#include <math.h>
#include <memory.h>

// Note: virtual function overloads appear in the virtual table
// in reverse order of appearance.

// VTABLE: LEGO1 0x100d4288
// VTABLE: BETA10 0x101b8440
// SIZE 0x08
class Vector2 {
protected:
	float* m_data; // 0x04

public:
	// FUNCTION: BETA10 0x100109e0
	Vector2(const float* p_data) { m_data = (float*) p_data; }

protected:
	// FUNCTION: LEGO1 0x10001f80
	// FUNCTION: BETA10 0x10010a20
	virtual void AddImpl(const float* p_value)
	{
		m_data[0] += p_value[0];
		m_data[1] += p_value[1];
	} // vtable+0x04

	// FUNCTION: LEGO1 0x10001fa0
	// FUNCTION: BETA10 0x10010a80
	virtual void AddImpl(float p_value)
	{
		m_data[0] += p_value;
		m_data[1] += p_value;
	} // vtable+0x00

	// FUNCTION: LEGO1 0x10001fc0
	// FUNCTION: BETA10 0x10010ad0
	virtual void SubImpl(const float* p_value)
	{
		m_data[0] -= p_value[0];
		m_data[1] -= p_value[1];
	} // vtable+0x08

	// FUNCTION: LEGO1 0x10001fe0
	// FUNCTION: BETA10 0x10010b30
	virtual void MulImpl(const float* p_value)
	{
		m_data[0] *= p_value[0];
		m_data[1] *= p_value[1];
	} // vtable+0x10

	// FUNCTION: LEGO1 0x10002000
	// FUNCTION: BETA10 0x10010b90
	virtual void MulImpl(const float& p_value)
	{
		m_data[0] *= p_value;
		m_data[1] *= p_value;
	} // vtable+0x0c

	// FUNCTION: LEGO1 0x10002020
	// FUNCTION: BETA10 0x10010bf0
	virtual void DivImpl(const float& p_value)
	{
		m_data[0] /= p_value;
		m_data[1] /= p_value;
	} // vtable+0x14

	// FUNCTION: LEGO1 0x10002040
	// FUNCTION: BETA10 0x10010c50
	virtual float DotImpl(const float* p_a, const float* p_b) const
	{
		return p_b[0] * p_a[0] + p_b[1] * p_a[1];
	} // vtable+0x18

	// FUNCTION: LEGO1 0x10002060
	// FUNCTION: BETA10 0x10010c90
	virtual void SetData(float* p_data) { m_data = p_data; } // vtable+0x1c

	// FUNCTION: LEGO1 0x10002070
	// FUNCTION: BETA10 0x10010cc0
	virtual void EqualsImpl(const float* p_data) { memcpy(m_data, p_data, sizeof(float) * 2); } // vtable+0x20

public:
	// FUNCTION: LEGO1 0x1000c0f0
	// FUNCTION: BETA10 0x100116a0
	Vector2(float* p_data) { SetData(p_data); }

	// FUNCTION: LEGO1 0x10002090
	// FUNCTION: BETA10 0x10010d00
	virtual float* GetData() { return m_data; } // vtable+0x28

	// FUNCTION: LEGO1 0x100020a0
	// FUNCTION: BETA10 0x10010d30
	virtual const float* GetData() const { return m_data; } // vtable+0x24

	// FUNCTION: LEGO1 0x100020b0
	// FUNCTION: BETA10 0x10010d60
	virtual void Clear() { memset(m_data, 0, sizeof(float) * 2); } // vtable+0x2c

	// FUNCTION: LEGO1 0x100020d0
	// FUNCTION: BETA10 0x10010da0
	virtual float Dot(const float* p_a, const float* p_b) const { return DotImpl(p_a, p_b); } // vtable+0x3c

	// FUNCTION: LEGO1 0x100020f0
	// FUNCTION: BETA10 0x100108c0
	virtual float Dot(const Vector2& p_a, const Vector2& p_b) const
	{
		return DotImpl(p_a.m_data, p_b.m_data);
	} // vtable+0x38

	// FUNCTION: LEGO1 0x10002110
	// FUNCTION: BETA10 0x10010de0
	virtual float Dot(const float* p_a, const Vector2& p_b) const { return DotImpl(p_a, p_b.m_data); } // vtable+0x34

	// FUNCTION: LEGO1 0x10002130
	// FUNCTION: BETA10 0x10010e20
	virtual float Dot(const Vector2& p_a, const float* p_b) const { return DotImpl(p_a.m_data, p_b); } // vtable+0x30

	// FUNCTION: LEGO1 0x10002150
	// FUNCTION: BETA10 0x10010e60
	virtual float LenSquared() const { return m_data[0] * m_data[0] + m_data[1] * m_data[1]; } // vtable+0x40

	// FUNCTION: LEGO1 0x10002160
	// FUNCTION: BETA10 0x10010900
	virtual int Unitize()
	{
		float sq = LenSquared();

		if (sq > 0.0f) {
			sq = (float) sqrt((double) sq);
			if (sq > 0.0f) {
				DivImpl(sq);
				return 0;
			}
		}

		return -1;
	} // vtable+0x44

	// FUNCTION: LEGO1 0x100021c0
	// FUNCTION: BETA10 0x10010eb0
	virtual void operator+=(float p_value) { AddImpl(p_value); } // vtable+0x50

	// FUNCTION: LEGO1 0x100021d0
	// FUNCTION: BETA10 0x10010ee0
	virtual void operator+=(const float* p_other) { AddImpl(p_other); } // vtable+0x4c

	// FUNCTION: LEGO1 0x100021e0
	// FUNCTION: BETA10 0x10010f10
	virtual void operator+=(const Vector2& p_other) { AddImpl(p_other.m_data); } // vtable+0x48

	// FUNCTION: LEGO1 0x100021f0
	// FUNCTION: BETA10 0x10010f50
	virtual void operator-=(const float* p_other) { SubImpl(p_other); } // vtable+0x58

	// FUNCTION: LEGO1 0x10002200
	// FUNCTION: BETA10 0x10010f80
	virtual void operator-=(const Vector2& p_other) { SubImpl(p_other.m_data); } // vtable+0x54

	// FUNCTION: LEGO1 0x10002210
	// FUNCTION: BETA10 0x10010fc0
	virtual void operator*=(const float* p_other) { MulImpl(p_other); } // vtable+0x64

	// FUNCTION: LEGO1 0x10002220
	// FUNCTION: BETA10 0x10010ff0
	virtual void operator*=(const Vector2& p_other) { MulImpl(p_other.m_data); } // vtable+0x60

	// FUNCTION: LEGO1 0x10002230
	// FUNCTION: BETA10 0x10011030
	virtual void operator*=(const float& p_value) { MulImpl(p_value); } // vtable+0x5c

	// FUNCTION: LEGO1 0x10002240
	// FUNCTION: BETA10 0x10011060
	virtual void operator/=(const float& p_value) { DivImpl(p_value); } // vtable+0x68

	// FUNCTION: LEGO1 0x10002250
	// FUNCTION: BETA10 0x10011090
	virtual void operator=(const float* p_other) { EqualsImpl(p_other); } // vtable+0x70

	// FUNCTION: LEGO1 0x10002260
	// FUNCTION: BETA10 0x100110c0
	virtual void operator=(const Vector2& p_other) { EqualsImpl(p_other.m_data); } // vtable+0x6c

	float& operator[](int idx) { return m_data[idx]; }

	const float& operator[](int idx) const { return m_data[idx]; }

	// SYNTHETIC: LEGO1 0x10010be0
	// SYNTHETIC: BETA10 0x100121e0
	// Vector3::operator=

	// SYNTHETIC: LEGO1 0x100a9a30
	// SYNTHETIC: BETA10 0x1004af40
	// Vector4::operator=
};

// VTABLE: LEGO1 0x100d4518
// VTABLE: BETA10 0x101b8398
// SIZE 0x08
class Vector3 : public Vector2 {
protected:
	// FUNCTION: LEGO1 0x10003a60
	// FUNCTION: BETA10 0x10011100
	void AddImpl(const float* p_value) override
	{
		Vector2::AddImpl(p_value);
		m_data[2] += p_value[2];
	} // vtable+0x04

	// FUNCTION: LEGO1 0x10003a90
	// FUNCTION: BETA10 0x10011150
	void AddImpl(float p_value) override
	{
		m_data[0] += p_value;
		m_data[1] += p_value;
		m_data[2] += p_value;
	} // vtable+0x00

	// FUNCTION: LEGO1 0x10003ac0
	// FUNCTION: BETA10 0x100111c0
	void SubImpl(const float* p_value) override
	{
		Vector2::SubImpl(p_value);
		m_data[2] -= p_value[2];
	} // vtable+0x08

	// FUNCTION: LEGO1 0x10003af0
	// FUNCTION: BETA10 0x10011210
	void MulImpl(const float* p_value) override
	{
		Vector2::MulImpl(p_value);
		m_data[2] *= p_value[2];
	} // vtable+0x10

	// FUNCTION: LEGO1 0x10003b20
	// FUNCTION: BETA10 0x10011260
	void MulImpl(const float& p_value) override
	{
		Vector2::MulImpl(p_value);
		m_data[2] *= p_value;
	} // vtable+0x0c

	// FUNCTION: LEGO1 0x10003b50
	// FUNCTION: BETA10 0x100112b0
	void DivImpl(const float& p_value) override
	{
		Vector2::DivImpl(p_value);
		m_data[2] /= p_value;
	} // vtable+0x14

	// FUNCTION: LEGO1 0x10003b80
	// FUNCTION: BETA10 0x10011300
	float DotImpl(const float* p_a, const float* p_b) const override
	{
		return p_a[0] * p_b[0] + p_a[1] * p_b[1] + p_a[2] * p_b[2];
	} // vtable+0x18

	// FUNCTION: LEGO1 0x10002270
	// FUNCTION: BETA10 0x10011350
	virtual void EqualsCrossImpl(const float* p_a, const float* p_b)
	{
		m_data[0] = p_a[1] * p_b[2] - p_a[2] * p_b[1];
		m_data[1] = p_a[2] * p_b[0] - p_a[0] * p_b[2];
		m_data[2] = p_a[0] * p_b[1] - p_a[1] * p_b[0];
	} // vtable+0x74

	// FUNCTION: LEGO1 0x10003ba0
	// FUNCTION: BETA10 0x100113f0
	void EqualsImpl(const float* p_data) override { memcpy(m_data, p_data, sizeof(float) * 3); } // vtable+0x20

public:
	// FUNCTION: LEGO1 0x1001d150
	// FUNCTION: BETA10 0x10011660
	Vector3(float* p_data) : Vector2(p_data) {}

	// Hack: Some code initializes a Vector3 from a (most likely) const float* source.
	// Example: LegoCameraController::GetWorldUp
	// Vector3 however is a class that can mutate its underlying source, making
	// initialization with a const source fundamentally incompatible.

	// FUNCTION: BETA10 0x100109a0
	Vector3(const float* p_data) : Vector2(p_data) {}

	// FUNCTION: BETA10 0x1001d140
	float& operator[](int idx) { return m_data[idx]; }

	// FUNCTION: BETA10 0x1001d170
	const float& operator[](int idx) const { return m_data[idx]; }

	// FUNCTION: LEGO1 0x100022c0
	// FUNCTION: BETA10 0x10011430
	virtual void EqualsCross(const Vector3& p_a, const Vector3& p_b)
	{
		EqualsCrossImpl(p_a.m_data, p_b.m_data);
	} // vtable+0x80

	// FUNCTION: LEGO1 0x100022e0
	// FUNCTION: BETA10 0x10011470
	virtual void EqualsCross(const Vector3& p_a, const float* p_b) { EqualsCrossImpl(p_a.m_data, p_b); } // vtable+0x7c

	// FUNCTION: LEGO1 0x10002300
	// FUNCTION: BETA10 0x100114b0
	virtual void EqualsCross(const float* p_a, const Vector3& p_b) { EqualsCrossImpl(p_a, p_b.m_data); } // vtable+0x78

	// FUNCTION: LEGO1 0x10003bc0
	// FUNCTION: BETA10 0x100114f0
	void Clear() override { memset(m_data, 0, sizeof(float) * 3); } // vtable+0x2c

	// FUNCTION: LEGO1 0x10003bd0
	// FUNCTION: BETA10 0x10011530
	float LenSquared() const override
	{
		return m_data[0] * m_data[0] + m_data[1] * m_data[1] + m_data[2] * m_data[2];
	} // vtable+0x40

	// FUNCTION: LEGO1 0x10003bf0
	// FUNCTION: BETA10 0x100115a0
	virtual void Fill(const float& p_value)
	{
		m_data[0] = p_value;
		m_data[1] = p_value;
		m_data[2] = p_value;
	} // vtable+0x84

	friend class Mx3DPointFloat;
};

// VTABLE: LEGO1 0x100d45a0
// VTABLE: BETA10 0x101bac38
// SIZE 0x08
class Vector4 : public Vector3 {
protected:
	inline void AddImpl(const float* p_value) override;                      // vtable+0x04
	inline void AddImpl(float p_value) override;                             // vtable+0x00
	inline void SubImpl(const float* p_value) override;                      // vtable+0x08
	inline void MulImpl(const float* p_value) override;                      // vtable+0x10
	inline void MulImpl(const float& p_value) override;                      // vtable+0x0c
	inline void DivImpl(const float& p_value) override;                      // vtable+0x14
	inline float DotImpl(const float* p_a, const float* p_b) const override; // vtable+0x18
	inline void EqualsImpl(const float* p_data) override;                    // vtable+0x20

public:
	inline Vector4(float* p_data);

	// Some code initializes a Vector4 from a `const float*` source.
	// Example: `LegoCarBuild::CheckIntersections`
	// Vector4 however is a class that can mutate its underlying source, making
	// initialization with a const source fundamentally incompatible.
	// BETA10 appears to have two separate constructors for Vector4 as well,
	// supporting the theory that this decompilation is correct.

	inline Vector4(const float* p_data);

	inline void Clear() override;                                                     // vtable+0x2c
	inline float LenSquared() const override;                                         // vtable+0x40
	inline void Fill(const float& p_value) override;                                  // vtable+0x84
	inline virtual void SetMatrixProduct(const float* p_vec, const float* p_mat);     // vtable+0x8c
	inline virtual void SetMatrixProduct(const Vector4& p_a, const float* p_b);       // vtable+0x88
	inline virtual int NormalizeQuaternion();                                         // vtable+0x90
	inline virtual int EqualsHamiltonProduct(const Vector4& p_a, const Vector4& p_b); // vtable+0x94

	inline float& operator[](int idx);

	inline const float& operator[](int idx) const;

	friend class Mx4DPointFloat;
};

#ifdef COMPAT_MODE
#include "vector2d.inl.h"
#include "vector3d.inl.h"
#include "vector4d.inl.h"
#endif

#endif // VECTOR_H
