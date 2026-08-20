#!/usr/bin/env python3
# Craft a minimal but VALID Android binary XML (AXML) stream that the ManifestAmbiguity
# parser (AxmlToXml -> AxmlOpen/AxmlNext) accepts, so mayhem/test.sh has a deterministic
# known-answer input. Layout mirrors exactly what AxmlParser.c reads:
#   [head chunk] [string chunk] [resource chunk] [start-tag chunk] [end-tag chunk]
# The parser is byte-driven (GetInt32 = little-endian), so we emit little-endian int32s.
import struct, sys

def u32(x): return struct.pack('<I', x & 0xffffffff)

# ---- string pool: index 0 = "manifest" (tag name), index 1 = "test" (attr name) ----------
def enc_str(s):
    # AXML UTF-16LE string entry: [uint16 char-count][chars...][uint16 0 terminator]
    b = struct.pack('<H', len(s))
    b += s.encode('utf-16-le')
    b += b'\x00\x00'
    return b

STRINGS = ["manifest", "test"]
str_data = b''
offsets = []
for s in STRINGS:
    offsets.append(len(str_data))
    str_data += enc_str(s)
assert len(str_data) % 4 == 0, "string data must stay 4-byte aligned"

count = len(STRINGS)
string_offset = 28 + count * 4          # header(7 int32) + offsets table
chunk_size = string_offset + len(str_data)
string_chunk  = u32(0x001c0001)         # CHUNK_STRING
string_chunk += u32(chunk_size)
string_chunk += u32(count)
string_chunk += u32(0)                  # styleCount
string_chunk += u32(0)                  # unknown
string_chunk += u32(string_offset)
string_chunk += u32(0)                  # styleOffset (none)
for off in offsets:
    string_chunk += u32(off)
string_chunk += str_data
assert len(string_chunk) == chunk_size

# ---- resource chunk (minimal: no res-id table) --------------------------------------------
res_chunk  = u32(0x00080180)            # CHUNK_RESOURCE
res_chunk += u32(8)                     # chunkSize (==8 -> skip 0 ids)

# ---- start-tag chunk: <manifest test="true"> ----------------------------------------------
# common chunk head: type, size(unused), line(unused), unknown
start  = u32(0x00100102)                # CHUNK_STARTTAG
start += u32(0) + u32(0) + u32(0)       # size/line/unknown (parser skips)
start += u32(0xffffffff)                # tagUri (no namespace)
start += u32(0)                         # tagName -> "manifest"
start += u32(0xffffffff)                # flags (skipped)
start += u32(1)                         # attr count (low 16 bits)
start += u32(0)                         # classAttribute (skipped)
# one attribute: uri, name, string, type<<24, data
start += u32(0xffffffff)                # attr uri (no prefix)
start += u32(1)                         # attr name -> "test"
start += u32(0xffffffff)                # attr string (unused, type != STRING)
start += u32(18 << 24)                  # type = ATTR_BOOLEAN (18), stored in high byte
start += u32(1)                         # data = 1 -> "true"

# ---- end-tag chunk: </manifest> -----------------------------------------------------------
end  = u32(0x00100103)                  # CHUNK_ENDTAG
end += u32(0) + u32(0) + u32(0)         # size/line/unknown
end += u32(0xffffffff)                  # tagUri
end += u32(0)                           # tagName -> "manifest"

body = string_chunk + res_chunk + start + end
total = 8 + len(body)                   # + head chunk (magic + filesize)
head  = u32(0x00080003) + u32(total)    # CHUNK_HEAD, file size must equal total
blob  = head + body
assert len(blob) == total

with open(sys.argv[1], 'wb') as f:
    f.write(blob)
sys.stderr.write("wrote %d bytes\n" % len(blob))
