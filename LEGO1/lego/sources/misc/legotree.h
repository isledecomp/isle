#ifndef __LEGOTREE_H
#define __LEGOTREE_H

#ifdef _DEBUG
#include <stdio.h>
#endif
#include "decomp.h"
#include "legotypes.h"

class LegoStorage;

// VTABLE: LEGO1 0x100db778
// SIZE 0x04
class LegoTreeNodeData {
public:
	// FUNCTION: BETA10 0x101803b0
	LegoTreeNodeData() {}

	// FUNCTION: LEGO1 0x1009a0e0
	// FUNCTION: BETA10 0x101803e0
	virtual ~LegoTreeNodeData() {}

	// FUNCTION: LEGO1 0x10099fe0
	virtual LegoResult Read(LegoStorage* p_storage) { return SUCCESS; } // vtable+0x04

	// FUNCTION: LEGO1 0x10099ff0
	virtual LegoResult Write(LegoStorage* p_storage) { return SUCCESS; } // vtable+0x08

	// SYNTHETIC: LEGO1 0x1009a000
	// LegoTreeNodeData::`scalar deleting destructor'
};

// VTABLE: LEGO1 0x100db764
// VTABLE: BETA10 0x101c37f4
// SIZE 0x10
class LegoTreeNode {
public:
	LegoTreeNode();
	virtual ~LegoTreeNode();

	// FUNCTION: BETA10 0x100595a0
	LegoTreeNodeData* GetData() { return m_data; }

	// FUNCTION: BETA10 0x100736f0
	void SetData(LegoTreeNodeData* p_data) { m_data = p_data; }

	// FUNCTION: BETA10 0x10012150
	LegoU32 GetNumChildren() { return m_numChildren; }

	// FUNCTION: BETA10 0x10073370
	void SetNumChildren(LegoU32 p_numChildren) { m_numChildren = p_numChildren; }

	// FUNCTION: BETA10 0x10012180
	LegoTreeNode* GetChild(LegoU32 p_i) { return m_children[p_i]; }

	void SetChild(LegoU32 p_i, LegoTreeNode* p_child) { m_children[p_i] = p_child; }

	// FUNCTION: BETA10 0x100733a0
	LegoTreeNode** GetChildren() { return m_children; }

	// FUNCTION: BETA10 0x10073720
	void SetChildren(LegoTreeNode** p_children) { m_children = p_children; }

	// SYNTHETIC: LEGO1 0x10099d80
	// SYNTHETIC: BETA10 0x10188cb0
	// LegoTreeNode::`scalar deleting destructor'

protected:
	LegoTreeNodeData* m_data;  // 0x04
	LegoU32 m_numChildren;     // 0x08
	LegoTreeNode** m_children; // 0x0c
};

// VTABLE: LEGO1 0x100db768
// SIZE 0x08
class LegoTree {
public:
	LegoTree();
	virtual ~LegoTree();

	// FUNCTION: BETA10 0x100121b0
	LegoTreeNode* GetRoot() { return m_root; }

	// FUNCTION: BETA10 0x10073750
	void SetRoot(LegoTreeNode* p_root) { m_root = p_root; }

	virtual LegoResult Read(LegoStorage* p_storage);  // vtable+0x04
	virtual LegoResult Write(LegoStorage* p_storage); // vtable+0x08

	// SYNTHETIC: LEGO1 0x10099de0
	// LegoTree::`scalar deleting destructor'

protected:
	LegoResult Read(LegoStorage* p_storage, LegoTreeNode*& p_node);
	LegoResult Write(LegoStorage* p_storage, LegoTreeNode* p_node);
	void Delete(LegoTreeNode* p_node);

	virtual LegoTreeNodeData* CreateData(); // vtable+0x0c

	LegoTreeNode* m_root; // 0x04
};

// Name of a node while a LegoForest is being put together
// SIZE 0x08
class LegoTreeNodeName : public LegoTreeNodeData {
public:
	LegoTreeNodeName() {}
	~LegoTreeNodeName() override {}

	const LegoChar* GetName() { return m_name; }
	void SetName(const LegoChar* p_name) { m_name = p_name; }

protected:
	const LegoChar* m_name; // 0x04
};

// A node and the name of the node it belongs under. A node without a parent is the root of a tree.
// SIZE 0x10
class LegoTreeRecord {
public:
	const LegoChar* GetName() { return m_name; }
	const LegoChar* GetParentName() { return m_parentName; }
	LegoTreeNode* GetNode() { return m_node; }
	void SetNode(LegoTreeNode* p_node) { m_node = p_node; }

protected:
	undefined4 m_unk0x00;         // 0x00
	const LegoChar* m_name;       // 0x04
	const LegoChar* m_parentName; // 0x08
	LegoTreeNode* m_node;         // 0x0c
};

// A set of trees, put together from a flat list of records. Not used by the game.
// VTABLE: BETA10 0x101c3810
// SIZE 0x0c
class LegoForest {
public:
	LegoForest();
	virtual ~LegoForest();

	void Add(LegoTreeRecord* p_records, LegoU32 p_numRecords);

protected:
	void Place(LegoTreeRecord* p_records, LegoU32 p_numRecords, LegoU32 p_index);

	virtual LegoTree* CreateTree() = 0; // vtable+0x04

	LegoTree** m_trees; // 0x04
	LegoU32 m_numTrees; // 0x08
};

#endif // __LEGOTREE_H
