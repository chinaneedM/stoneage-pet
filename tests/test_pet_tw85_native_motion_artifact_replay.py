import unittest
from tools.pet_tw85_native_motion_artifact_replay import summarize
from tools.pet_tw85_native_motion_recon import SOURCE, PACKED, UNPACKED

class ArtifactReplay(unittest.TestCase):
    def fixture(self):
        r={'source_unpacked_sha256':UNPACKED,'source_packed_sha256':PACKED,
           'same_carrier_sprite_pair':{k:v for k,v in SOURCE.items() if k!='sa.exe'},
           'candidate_counts':{'import_indirect_sites':1,'sprite_filename_reference_sites':0,'uint32_max_compare_candidates':2},
           'timer_audio_import_names':['timeGetTime'],'sprite_filename_candidates':[],
           'sentinel_behavior_verified':False,'timer_units_verified':False,
           'sound_word_semantics_verified':False,'original_executable_executed':False,
           'new_pixels_recovered':0,'official_species_count':None,
           'executable_sections':[{'rva':4096,'bytes':1024}],
           'import_indirect_sites':[{'rva':4200,'import':'timeGetTime','kind':'call'}],
           'sprite_filename_reference_sites':[],
           'uint32_max_compare_candidates':[{'rva':4210,'operand_kind':'memory'},{'rva':4700,'operand_kind':'register'}]}
        return r,dict(r)
    def test_distance_is_not_semantics(self):
        r,q=self.fixture()
        s=summarize(r,q)
        self.assertEqual(s['compare_operand_counts'],{'memory':1,'register':1})
        self.assertEqual(len(s['distance_only_triage'][0]['within_256_bytes']),1)
        self.assertFalse(s['semantic_link_verified'])
    def test_reject_promotion_and_out_of_section(self):
        r,q=self.fixture()
        r['timer_units_verified']=True
        with self.assertRaises(ValueError): summarize(r,q)
        r,q=self.fixture()
        r['uint32_max_compare_candidates'][0]['rva']=99999
        with self.assertRaises(ValueError): summarize(r,q)
