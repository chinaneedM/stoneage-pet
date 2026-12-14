import struct
import unittest
import zlib
from types import SimpleNamespace

from tools.pet_indexed_framebuffer_preview import (
    PreviewPolicy,grayscale_table,compose_centered,rgba_png,FramebufferPlayback)


def sample(pixels=b"\x00\x01\x02\x03"):
    return {"grade":"strict_indexed","width":2,"height":2,"pixel_indices":pixels,
            "x":-9,"y":3,"sound_word":42}


class Reader:
    def __init__(self):
        self.stale=False
        self.rows=[sample(),{"grade":"sentinel_unmapped","pixel_indices":None,"sound_word":99},
                   dict(sample(b"\x04\x05\x06\x07"),grade="bounded_terminal_zero")]
    def read_frame(self,plan,index):
        if self.stale:
            raise ValueError("stale")
        return self.rows[index]


class PreviewTests(unittest.TestCase):
    def policy(self,**kw):
        return PreviewPolicy(**dict({"width":2,"height":2,"palette":grayscale_table(),
            "transparent_index":0,"flip_vertical":True,"interval_ms":100},**kw))

    def test_actual_rgba_pixels_orientation_and_transparency(self):
        p=self.policy()
        pixels=compose_centered(sample(),p)
        self.assertEqual(pixels,bytes([2,2,2,255,3,3,3,255,0,0,0,0,1,1,1,255]))
        p=self.policy(width=1,height=1,flip_vertical=False)
        self.assertEqual(compose_centered(sample(),p),bytes([3,3,3,255]))
        p=self.policy(transparent_index=None,flip_vertical=False)
        self.assertEqual(compose_centered(sample(),p)[:4],bytes([0,0,0,255]))

    def test_png_scanline_round_trip(self):
        p=self.policy()
        rgba=compose_centered(sample(),p)
        png=rgba_png(rgba,p)
        self.assertEqual(png[:8],b"\x89PNG\r\n\x1a\n")
        pos=8
        chunks={}
        while pos<len(png):
            n=struct.unpack_from(">I",png,pos)[0]
            tag=png[pos+4:pos+8]
            data=png[pos+8:pos+8+n]
            self.assertEqual(zlib.crc32(tag+data)&0xffffffff,struct.unpack_from(">I",png,pos+8+n)[0])
            chunks[tag]=data
            pos+=12+n
        self.assertEqual(zlib.decompress(chunks[b"IDAT"]),b"\x00"+rgba[:8]+b"\x00"+rgba[8:])
        self.assertEqual(chunks[b"IHDR"],struct.pack(">IIBBBBB",2,2,8,6,0,0,0))

    def test_playback_sentinel_blank_pause_wrap_and_stale(self):
        reader=Reader()
        play=FramebufferPlayback(reader,SimpleNamespace(frames=(0,1,2)),self.policy())
        self.assertEqual(play.play()["index"],0)
        self.assertEqual(play.advance(99),())
        sentinel,=play.advance(1)
        self.assertEqual(sentinel["rgba"],bytes(16))
        self.assertEqual(sentinel["event"]["sound_word"],99)
        self.assertFalse(sentinel["native_render_verified"])
        bounded,first=play.advance(200)
        self.assertEqual((bounded["event"]["grade"],first["index"]),("bounded_terminal_zero",0))
        play.pause()
        self.assertEqual(play.advance(200),())
        play.play()
        reader.stale=True
        with self.assertRaisesRegex(ValueError,"stale"):
            play.advance(100)
        self.assertFalse(play.playing)
        self.assertEqual(play.index,0)

    def test_advance_memory_budget(self):
        reader=Reader()
        play=FramebufferPlayback(reader,SimpleNamespace(frames=(0,1,2)),self.policy(width=1024,height=1024))
        play.playing=True
        with self.assertRaisesRegex(ValueError,"bounded"):
            play.advance(1000)
        self.assertEqual(play.index,0)

    def test_fail_closed_on_invalid_policy_or_frame(self):
        for change in ({"interval_ms":1},{"width":0},{"palette":b""},{"flip_vertical":1},{"transparent_index":256}):
            with self.assertRaises(ValueError):
                self.policy(**change)
        with self.assertRaises(ValueError):
            compose_centered(dict(sample(),grade="unknown"),self.policy())


if __name__=="__main__":
    unittest.main()
