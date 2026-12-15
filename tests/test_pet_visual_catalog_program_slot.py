"""Synthetic program/slot alternatives remain source-qualified."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_source_program_slot_crosswalk import build


class SlotCrosswalkTests(unittest.TestCase):
    def fixture(self):
        groups={str(i):dict(scope='PET71_NAMED_FULL_MOTION',graphic=101960+i,spr_sha256=str(i)*64)
                for i in range(1,4)}
        def row(program,slot,name,ids):
            return dict(program=program,slot=slot,name=name,portrait_alias=slot,
                        row_sha256='r',group_ids=ids,graphics=[groups[i]['graphic'] for i in ids])
        return dict(groups=groups,positions={
            'a:1':row('a',1,'A',['1']),'b:1':row('b',1,'A',['1','2']),
            'a:2':row('a',2,'B',['2']),'b:2':row('b',2,'B',['3']),
            'a:3':row('a',3,'C',['1']),'b:3':row('b',3,'D',['1']),
            'a:4':row('a',4,'A',['3'])})

    def test_source_scope_and_no_inferred_identity(self):
        q=build(self.fixture())
        self.assertEqual(q['summary']['slot_classes'],{'same_name_shared_core':1,'same_name_no_shared_core':1,
                                                       'name_only':1,'same_name_same_set':1})
        self.assertEqual(q['summary']['changed_names_within_program'],1)
        self.assertEqual(q['summary']['changed_names_across_program_only'],1)
        self.assertEqual(q['slot_changes'][0]['common_fingerprints'],['1'*64])
        self.assertFalse(q['original_runtime_mapping_verified'])
        self.assertEqual(q['canonical_pet_merges'],0)
        self.assertIsNone(q['official_species_count'])

    def test_wrong_graphic_binding_fails(self):
        h=self.fixture();h['positions']['a:1']['graphics']=[-1]
        with self.assertRaisesRegex(ValueError,'graphic binding'):build(h)
        h=self.fixture();h['groups']['1']['scope']='not_pet'
        with self.assertRaisesRegex(ValueError,'source scope'):build(h)


if __name__=='__main__':unittest.main()
