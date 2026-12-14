import unittest
from io import BytesIO
from PIL import Image
from tools.pet_compatible_playback import CompatiblePlayback,compatible_providers
from tools.pet_indexed_framebuffer_preview import PreviewPolicy,grayscale_table


class FixtureProvider:
    def __init__(self):
        self.stale=False
    def sequence_for_slot(self,*,slot,source,source_id,spr_sha256,sequence_index):
        return {"scope":"FULL_TW10_SOURCE_SEQUENCE","source":source,"source_id":source_id,
                "paths":["a","b"],"original_palette_verified":False,"original_timing_verified":False}
    def read_frame(self,binding,index):
        if self.stale:
            raise ValueError("stale")
        buf=BytesIO()
        Image.new("RGBA",(2,2),(10+index,50,90,255)).save(buf,format="PNG")
        return buf.getvalue()


class CompatibleTests(unittest.TestCase):
    def test_explicit_playback_and_stale(self):
        assets=FixtureProvider()
        option=dict(source="tw10",source_id="fixture",spr_sha256="fixture",sequence_index=0)
        policy=PreviewPolicy(2,2,grayscale_table(),0,False,100)
        playback=CompatiblePlayback(assets,slot=0,option=option,policy=policy)
        first=playback.play()
        self.assertEqual(first["rgba"],bytes([10,50,90,255])*4)
        second,=playback.advance(100)
        self.assertEqual(second["rgba"],bytes([11,50,90,255])*4)
        self.assertFalse(second["native_render_verified"])
        assets.stale=True
        with self.assertRaisesRegex(ValueError,"stale"):
            playback.advance(100)
        self.assertFalse(playback.playing)

    def test_no_owner_package(self):
        with compatible_providers(None) as providers:
            self.assertEqual(providers,{})


if __name__=="__main__":
    unittest.main()
