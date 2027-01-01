#include "legostorage.h"

// legotree.h is not part of the precompiled header: its inline functions come behind the first function using them
#pragma hdrstop
#include "legotree.h"

#include "decomp.h"

#include <crtdbg.h>
#include <string.h>
#include "decomp_pad.h"

DECOMP_PAD(Legotree, 1, 4, 4)

DECOMP_SIZE_ASSERT(LegoTreeNodeData, 0x04)
DECOMP_SIZE_ASSERT(LegoTreeNode, 0x010)
DECOMP_SIZE_ASSERT(LegoTree, 0x08)

// FUNCTION: LEGO1 0x10099d60
// FUNCTION: BETA10 0x10187dd0
LegoTreeNode::LegoTreeNode()
{
	m_data = NULL;
	m_numChildren = 0;
	m_children = NULL;
}

// FUNCTION: LEGO1 0x10099da0
// FUNCTION: BETA10 0x10187e10
LegoTreeNode::~LegoTreeNode()
{
	if (m_data) {
		delete m_data;
	}
	if (m_children) {
		delete[] m_children;
	}
}

// FUNCTION: LEGO1 0x10099dd0
LegoTree::LegoTree()
{
	m_root = NULL;
}

// FUNCTION: LEGO1 0x10099e00
LegoTree::~LegoTree()
{
	if (m_root) {
		Delete(m_root);
	}
}

// FUNCTION: LEGO1 0x10099e20
// FUNCTION: BETA10 0x10188082
LegoResult LegoTree::Read(LegoStorage* p_storage)
{
	return Read(p_storage, m_root);
}

// FUNCTION: LEGO1 0x10099e40
// FUNCTION: BETA10 0x101880ad
LegoResult LegoTree::Write(LegoStorage* p_storage)
{
	return Write(p_storage, m_root);
}

// FUNCTION: LEGO1 0x10099e60
LegoResult LegoTree::Read(LegoStorage* p_storage, LegoTreeNode*& p_node)
{
	LegoResult result;
	p_node = new LegoTreeNode();
	p_node->SetData(CreateData());
	if ((result = p_node->GetData()->Read(p_storage)) != SUCCESS) {
		return result;
	}
	LegoU32 numChildren;
	if ((result = p_storage->Read(&numChildren, sizeof(LegoU32))) != SUCCESS) {
		return result;
	}
	if (numChildren) {
		p_node->SetChildren(new LegoTreeNode*[numChildren]);
		for (LegoU32 i = 0; i < numChildren; i++) {
			LegoTreeNode* node;
			if ((result = Read(p_storage, node)) != SUCCESS) {
				return result;
			}
			p_node->SetNumChildren(p_node->GetNumChildren() + 1);
			p_node->SetChild(i, node);
		}
	}
	return SUCCESS;
}

// FUNCTION: LEGO1 0x10099f70
LegoTreeNodeData* LegoTree::CreateData()
{
	return new LegoTreeNodeData();
}

// FUNCTION: LEGO1 0x1009a020
LegoResult LegoTree::Write(LegoStorage* p_storage, LegoTreeNode* p_node)
{
	LegoResult result;
	if (p_node->GetData()) {
		if ((result = p_node->GetData()->Write(p_storage)) != SUCCESS) {
			return result;
		}
	}
	LegoU32 numChildren = p_node->GetNumChildren();
	if ((result = p_storage->Write(&numChildren, sizeof(LegoU32))) != SUCCESS) {
		return result;
	}
	for (LegoU32 i = 0; i < p_node->GetNumChildren(); i++) {
		if ((result = Write(p_storage, p_node->GetChild(i))) != SUCCESS) {
			return result;
		}
	}
	return SUCCESS;
}

// FUNCTION: LEGO1 0x1009a0a0
void LegoTree::Delete(LegoTreeNode* p_node)
{
	for (LegoU32 i = 0; i < p_node->GetNumChildren(); i++) {
		Delete(p_node->GetChild(i));
	}
	delete p_node;
}

// FUNCTION: BETA10 0x10188564
LegoForest::LegoForest()
{
	m_trees = NULL;
	m_numTrees = 0;
}

// FUNCTION: BETA10 0x1018859a
LegoForest::~LegoForest()
{
	if (m_trees) {
		for (LegoU32 i = 0; i < m_numTrees; i++) {
			delete m_trees[i];
		}

		delete[] m_trees;
	}
}

// FUNCTION: BETA10 0x10188634
void LegoForest::Add(LegoTreeRecord* p_records, LegoU32 p_numRecords)
{
	LegoU32 numRoots, i;

	for (i = 0; i < p_numRecords; i++) {
		Place(p_records, p_numRecords, i);
	}

	// The names were only needed to put the nodes in their place
	for (i = 0; i < p_numRecords; i++) {
		if (p_records[i].GetNode()) {
			delete p_records[i].GetNode()->GetData();
			p_records[i].GetNode()->SetData(NULL);
		}
	}

	numRoots = 0;
	for (i = 0; i < p_numRecords; i++) {
		if (p_records[i].GetNode() && !*p_records[i].GetParentName()) {
			numRoots++;
		}
	}

	LegoTree** trees = new LegoTree*[m_numTrees + numRoots];

	if (m_numTrees) {
		memcpy(trees, m_trees, m_numTrees * sizeof(LegoTree*));
		delete[] m_trees;
	}

	LegoU32 index = m_numTrees;
	for (i = 0; i < p_numRecords; i++) {
		if (p_records[i].GetNode() && !*p_records[i].GetParentName()) {
			trees[index] = CreateTree();
			trees[index]->SetRoot(p_records[i].GetNode());
			index++;
		}
	}

	m_trees = trees;
	m_numTrees += numRoots;
}

// FUNCTION: BETA10 0x10188870
void LegoForest::Place(LegoTreeRecord* p_records, LegoU32 p_numRecords, LegoU32 p_index)
{
	if (p_records[p_index].GetNode()) {
		return;
	}

	if (!*p_records[p_index].GetParentName()) {
		p_records[p_index].SetNode(new LegoTreeNode());
		return;
	}

	const LegoChar* parentName = p_records[p_index].GetParentName();
	const LegoChar* name = p_records[p_index].GetName();

	for (LegoS32 i = p_index - 1; i >= 0; i--) {
		if (!strcmp(p_records[i].GetName(), parentName)) {
			LegoBool duplicate = FALSE;

			if (!p_records[i].GetNode()) {
				Place(p_records, p_numRecords, i);
			}

			if (p_records[i].GetNode()) {
				LegoU32 numChildren = p_records[i].GetNode()->GetNumChildren();

				if (numChildren) {
					LegoTreeNode** children = p_records[i].GetNode()->GetChildren();

					for (LegoU32 j = 0; j < numChildren; j++) {
						LegoTreeNodeName* data = (LegoTreeNodeName*) children[j]->GetData();

						if (data && !strcmp(data->GetName(), name)) {
							duplicate = TRUE;
							break;
						}
					}
				}
			}

			if (!duplicate) {
				if (p_records[i].GetNode()) {
					p_records[p_index].SetNode(new LegoTreeNode());
					LegoTreeNodeName* data = new LegoTreeNodeName();
					data->SetName(name);
					p_records[p_index].GetNode()->SetData(data);

					LegoU32 numChildren = p_records[i].GetNode()->GetNumChildren();
					LegoTreeNode** children = new LegoTreeNode*[numChildren + 1];

					if (numChildren) {
						memcpy(children, p_records[i].GetNode()->GetChildren(), numChildren * sizeof(LegoTreeNode*));
						delete[] p_records[i].GetNode()->GetChildren();
					}

					children[numChildren] = p_records[p_index].GetNode();
					p_records[i].GetNode()->SetNumChildren(numChildren + 1);
					p_records[i].GetNode()->SetChildren(children);
				}

				return;
			}
		}
	}

	_RPT1(_CRT_ASSERT, "Cannot place child %s(could be duplicate)\n", name);
}

DECOMP_PAD(LegotreeEnd, 1, 7, 5)
