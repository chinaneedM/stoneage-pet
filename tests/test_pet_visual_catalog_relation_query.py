"""Public receipt binding and synthetic direct-query regression; no private pixels."""
import os
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from pet_visual_catalog_relation_query import RelationIndex, read_receipt, describe, RECEIPT
from pet_visual_catalog_display import RelationWindow


def inputs(q):
    # Public test constructs only binding stubs from the already accepted receipt.
    # Runtime independently verifies the complete HF74 blob before this index.
    groups, records={}, {}
    for row in q['relations']:
        for gid, graphic, digest in row['members']:
            groups[str(gid)]=dict(scope='PET71_NAMED_FULL_MOTION',graphic=graphic,spr_sha256=digest)
            records[digest]=dict(names=('fixture',),graphics=(graphic,),options=[])
    for r in q['tw10_r10']:
        h=f"{r['group']:064x}"
        groups[str(r['group'])]=dict(scope='PET71_NAMED_FULL_MOTION',graphic=r['graphic'],
                                    spr_sha256=h,animation_headers=r['strict']+r['withheld'])
        records[h]=dict(names=('cross',),graphics=(r['graphic'],),options=[])
    records['f'*64]=dict(names=('unrelated',),graphics=(0,),options=[])
    return groups,records


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.q=read_receipt()
        self.groups,self.records=inputs(self.q)
        self.index=RelationIndex(self.q,self.groups,self.records)

    def test_all_direct_pairs_reciprocal_not_identity(self):
        actual=[]
        for h in self.records:
            out=self.index.lookup(h)
            self.assertIsNone(out['canonical_pet_id'])
            self.assertIsNone(out['unified_game_fields'])
            for r in out['direct']:
                peer=r['peer_sha256']
                self.assertNotEqual(h,peer)
                back=[x for x in self.index.lookup(peer)['direct'] if x['peer_sha256']==h]
                self.assertEqual(len(back),1)
                self.assertEqual(back[0]['kind'],r['kind'])
                self.assertEqual(back[0]['fourth_word_frames'],r['fourth_word_frames'])
                self.assertEqual(back[0]['peer_group'],r['own_group'])
                actual.append((h,peer))
        self.assertEqual(len(actual),200)
        self.assertEqual(len(set(actual)),200)

    def test_exception_single_triple_and_no_evidence(self):
        for row in self.q['relations']:
            h=row['members'][0][2]
            out=self.index.lookup(h)
            text=describe(out)
            self.assertEqual(len(out['direct']),len(row['members'])-1)
            self.assertIn('非宠物身份',text)
            if row['kind']=='one_sequence_differs':
                self.assertIn('103/104',text)
                self.assertIn('[102, 4, 7]',text)
            elif row['kind']=='single_recorded_sequence':
                self.assertIn('非完整外观证明',text)
        out=self.index.lookup('f'*64)
        self.assertIn('不代表外观唯一',describe(out))
        for c in self.q['tw10_r10']:
            out=self.index.lookup(self.groups[str(c['group'])]['spr_sha256'])
            self.assertEqual(out['cross_carrier'],c)
            self.assertIn('排除',describe(out))
        with self.assertRaises(ValueError):
            self.index.lookup('unknown')

    def test_mutation_refused_and_results_independent(self):
        h=self.q['relations'][0]['members'][0][2]
        before=deepcopy(self.records)
        result=self.index.lookup(h)
        result['direct'][0]['peer_sha256']='wrong'
        self.assertNotEqual(self.index.lookup(h)['direct'][0]['peer_sha256'],'wrong')
        self.assertEqual(before,self.records)
        with TemporaryDirectory() as d:
            p=Path(d)/'modified.json'
            p.write_bytes(RECEIPT.read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'receipt identity'):
                read_receipt(p)
        broken=deepcopy(self.groups)
        broken[str(self.q['relations'][0]['members'][0][0])]['graphic']=-1
        with self.assertRaisesRegex(ValueError,'source binding'):
            RelationIndex(self.q,broken,self.records)
        bad=deepcopy(self.q)
        bad['canonical_pet_merges']=1
        with self.assertRaisesRegex(ValueError,'evidence boundary'):
            RelationIndex(bad,self.groups,self.records)
        bad=deepcopy(self.q)
        bad['relations'].append(bad['relations'][0])
        with self.assertRaisesRegex(ValueError,'duplicate direct pair'):
            RelationIndex(bad,self.groups,self.records)

    def test_direct_only_even_when_paths_overlap(self):
        q=deepcopy(self.q)
        a,b=q['relations'][0]['members']
        c=q['relations'][1]['members'][0]
        r=deepcopy(q['relations'][0])
        r['members']=[b,c]
        r['fields']=[[b[0],c[0],0,0,0,0]]
        r['prior_preview_pairs']=[]
        q['relations']=[q['relations'][0],r]
        idx=RelationIndex(q,self.groups,self.records)
        self.assertEqual([x['peer_sha256'] for x in idx.lookup(a[2])['direct']],[b[2]])
        self.assertEqual(len(idx.lookup(b[2])['direct']),2)


@unittest.skipUnless(os.environ.get('DISPLAY') or os.environ.get('REQUIRE_PET_TK'),'Tk display required')
class WindowTests(unittest.TestCase):
    def test_selection_and_search_clear_without_action_substitution(self):
        import tkinter as tk
        q=read_receipt()
        groups,records=inputs(q)
        a,b=[m[2] for m in q['relations'][0]['members']]
        c=Mock()
        c.records=records
        c.relation_index=RelationIndex(q,groups,records)
        c.search.side_effect=lambda text,only: [] if text else [a,b]
        root=tk.Tk()
        self.addCleanup(root.destroy)
        w=RelationWindow(root,c)
        w.select_resource(a)
        root.update()
        self.assertIn(b,w.relation_text.get('1.0','end'))
        self.assertEqual(w.h,a)
        self.assertIsNone(w.option)
        self.assertEqual(str(w.relation_text.cget('state')),'disabled')
        c.frame.assert_not_called()
        w.select_resource(b)
        self.assertIn(a,w.relation_text.get('1.0','end'))
        w.query.set('missing')
        root.update()
        self.assertNotIn(a,w.relation_text.get('1.0','end'))
        self.assertIsNone(w.h)
        c.frame.assert_not_called()


if __name__=='__main__':
    unittest.main()
