import unittest
from tools.pet_missing_compatible_batch import inventory_missing


class InventoryTests(unittest.TestCase):
    def test_exact_missing_routes_preserve_all_options_and_one_identity(self):
        routes={10:{"coverage":"absent","selected_resource":None,
            "compatible_options":(("hf74","4","hash",0),("hf74","5","hash2",1))},
            11:{"coverage":"all_referenced_bitmaps_decoded"}}
        cases={(2,8,10),(1,9,10),(3,4,11)}
        groups={4:("r4",10,"hash"),5:("r5",10,"hash2")}
        packages={"r4":("index","receipt","frame","prefix"),
                  "r5":("index2","receipt",("a","b"),"prefix")}
        rows=inventory_missing(routes,cases,groups,packages)
        self.assertEqual(len(rows),2)
        self.assertTrue(all((r["template_id"],r["variant_id"])==(1,9) for r in rows))
        self.assertEqual(rows[1]["declared_frame_packages"],("a","b"))
        groups[5]=("r5",11,"hash2")
        with self.assertRaisesRegex(ValueError,"identity mismatch"):
            inventory_missing(routes,cases,groups,packages)

    def test_no_automatic_selection(self):
        with self.assertRaises(ValueError):
            inventory_missing({1:{"coverage":"absent","selected_resource":"selected",
                "compatible_options":(("hf74","1","h",0),)}},{(1,2,1)},{},{})


if __name__=="__main__":
    unittest.main()
