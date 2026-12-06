import struct

def pack(sections):
 file=bytearray(48+32*len(sections));file[:8]=b'mrm_pri2'
 struct.pack_into('<IIH',file,16,48,len(file),len(sections))
 offset=0
 for i,(name,data) in enumerate(sections):
  entry=48+32*i;file[entry:entry+len(name)]=name
  struct.pack_into('<II',file,entry+24,offset,len(data)+40)
  file.extend(bytes(32)+data+bytes(8));offset+=len(data)+40
 return bytes(file)

def merge(*indexes):
 sections=[]
 for index in indexes:
  toc,data=struct.unpack_from('<II',index,16)
  count=struct.unpack_from('<H',index,24)[0];base=len(sections)
  for i in range(count):
   entry=toc+i*32;name=index[entry:entry+16].rstrip(b'\0')
   offset,size=struct.unpack_from('<II',index,entry+24)
   payload=bytearray(index[data+offset+32:data+offset+size-8])
   if name==b'[mrm_res_map2_]':
    for field in (4,8):struct.pack_into('<H',payload,field,struct.unpack_from('<H',payload,field)[0]+base)
    env=struct.unpack_from('<H',payload)[0];types,dirs,groups=struct.unpack_from('<3H',payload,10)
    items,candidates=struct.unpack_from('<II',payload,16)
    start=32+env+types*8+dirs*4+groups*4+items*4+struct.unpack_from('<I',payload,28)[0]
    for j in range(candidates):
     at=start+j*8+6;struct.pack_into('<H',payload,at,struct.unpack_from('<H',payload,at)[0]+base)
   sections.append((name,payload))
 return pack(sections)

def target_sizes():
 values=[('256','Assets/big image.png'),('24','Assets/test image.png')]
 base=pri(values[0][1],values[0][0],kind=4,key='Image',value_kind=5)
 toc,data=struct.unpack_from('<II',base,16);sections=[]
 for i in range(4):
  entry=toc+i*32;offset,size=struct.unpack_from('<II',base,entry+24)
  sections.append((base[entry:entry+16].rstrip(b'\0'),bytearray(base[data+offset+32:data+offset+size-8])))
 text=''.join(value+'\0' for value,_ in values).encode('utf-16le')
 decision=bytearray(72+len(text))
 struct.pack_into('<6H',decision,0,2,2,2,1,4,len(text)//2)
 struct.pack_into('<2H',decision,12,0,2)
 for i in range(2):
  struct.pack_into('<2H',decision,16+i*4,2+i,1)
  struct.pack_into('<4H',decision,24+i*8,i,100,0,0)
  struct.pack_into('<HHII',decision,40+i*12,0,4,0,0 if i==0 else len(values[0][0])+1)
 struct.pack_into('<4H',decision,64,0,1,0,1);decision[72:]=text
 mapping=sections[2][1];mapping.extend(bytes(8));struct.pack_into('<I',mapping,20,2)
 mapping[56]=1;struct.pack_into('<HH',mapping,60,1,3)
 payload=bytearray(20);struct.pack_into('<H',payload,4,2)
 for i,(_,value) in enumerate(values):
  raw=(value+'\0').encode();struct.pack_into('<HH',payload,12+i*4,len(payload)-20,len(raw));payload.extend(raw)
 sections[1]=(sections[1][0],decision);sections[3]=(sections[3][0],payload)
 return pack(sections)

def pri(value, language=None, kind=0, key="Greeting", locator=1, schema_reference=0, value_kind=4, schema_version=1, decision_set=0, sentinels=False, payload=None):
 def u16(b,o,v): struct.pack_into('<H',b,o,v)
 def u32(b,o,v): struct.pack_into('<I',b,o,v)
 # One schema scope and a leaf named Resources/Greeting.
 names=('\0Resources\0'+key+'\0').encode('utf-16le')
 schema=bytearray(46+24+36+8+4+len(names));u16(schema,0,schema_version)
 u32(schema,36,1);u32(schema,40,2);u32(schema,50,3);u32(schema,62,len(names)//2)
 nodes=70
 u16(schema,nodes+12,0);u16(schema,nodes+14,9);schema[nodes+19]=0x10;u16(schema,nodes+20,1)
 u16(schema,nodes+24,1);u16(schema,nodes+26,len(key));u16(schema,nodes+32,11);u16(schema,nodes+34,0)
 schema[-len(names):]=names
 # One decision, one set. Optional Language qualifier; no fallback.
 if sentinels:
  text=('\0'+language+'\0').encode('utf-16le')
  decision=bytearray(78+len(text))
  for off,v in [(0,2),(2,2),(4,2),(6,3),(8,3),(10,len(text)//2),(18,1),(20,2),(22,1),(28,1),(30,1),(40,1),(42,100),(62,kind),(74,1),(76,1)]:u16(decision,off,v)
  u32(decision,68,1);decision[78:]=text
 elif language:
  text=(language+'\0').encode('utf-16le')
  decision=bytearray(12+4+4+8+12+4+len(text))
  for off,v in [(0,1),(2,1),(4,1),(6,1),(8,2),(10,len(text)//2),(14,1),(16,1),(18,1)]:u16(decision,off,v)
  u16(decision,22,100);u16(decision,30,kind);u16(decision,40,decision_set);u16(decision,42,0);decision[44:]=text
 else:
  decision=bytearray(22)
  for off,v in [(4,1),(6,1),(8,1),(14,1)]:u16(decision,off,v)
 types=7 if sentinels else 1
 directories=32+types*8;items=directories+4;candidates=items+4
 map=bytearray(candidates+8);u16(map,4,0);u16(map,6,schema_reference);u16(map,8,1);u16(map,10,types);u16(map,12,1);u32(map,16,1);u32(map,20,1)
 for i in range(types):u32(map,32+i*8,4 if sentinels else 0);u32(map,36+i*8,i if sentinels else value_kind)
 u16(map,items,2 if sentinels else 0);map[candidates]=locator;map[candidates+1]=value_kind if sentinels else 0;u16(map,candidates+6,3)
 text=payload if payload is not None else (value+'\0').encode();data=bytearray(16+len(text));u16(data,4,1);u16(data,14,len(text));data[16:]=text
 sections=[schema,decision,map,data]
 names=[b'[mrm_hschema]',b'[mrm_decn_info]',b'[mrm_res_map2_]',b'[mrm_dataitem]']
 return pack(list(zip(names,sections)))
def sparse_pri(empty_candidate=0):
 """A populated map followed by an empty slot, with the original candidate intact."""
 original=pri('sparse resource','en-US',sentinels=True)
 toc,data=struct.unpack_from('<II',original,16)
 sections=[]
 count=struct.unpack_from('<H',original,24)[0]
 for i in range(count):
  entry=toc+i*32
  name=original[entry:entry+16].rstrip(b'\0')
  offset,size=struct.unpack_from('<II',original,entry+24)
  body=original[data+offset+32:data+offset+size-8]
  if name==b'[mrm_res_map2_]':
   types=struct.unpack_from('<H',body,10)[0]
   directories=32+types*8
   header=bytearray(body[:directories])
   struct.pack_into('<H',header,14,1) # One range group.
   struct.pack_into('<I',header,16,2) # Populated item and empty slot.
   item=body[directories+4:directories+8]
   candidates=body[directories+8:]
   body=bytes(header)+struct.pack('<HHHH',0,0,2,0)+item+struct.pack('<HH',0,empty_candidate)+candidates
  sections.append((name,body))
 return pack(sections)

if __name__=='__main__':
 from pathlib import Path
 dest=Path(__file__).resolve().parent;dest.mkdir(parents=True,exist_ok=True)
 for name,lang,text in [('en','en-US','Hello from separate resources'),('fr','fr-FR','Bonjour des ressources'),('base',None,'Application fallback')]:
  (dest/(name+'.pri')).write_bytes(pri(text,lang))

 for name,value,kind,key,text in [('scale100','100',2,'Scale','scale 100'),('scale200','200',2,'Scale','scale 200'),('dx9','DX9',8,'Graphics','dx9'),('dx11','DX11',8,'Graphics','dx11')]:
  (dest/(name+'.pri')).write_bytes(pri(text,value,kind,key))

 for name,options in [('external',{'locator':2}),('schema-reference',{'schema_reference':1}),('file-value',{'value_kind':1})]:
  (dest/(name+'.pri')).write_bytes(pri('unsupported','en-US',**options))

 (dest/'unsupported-qualifier.pri').write_bytes(pri('unsupported','custom',kind=99))

 (dest/'invalid-schema.pri').write_bytes(pri('unsupported','en-US',schema_version=2))
 (dest/'invalid-decision.pri').write_bytes(pri('unsupported','en-US',decision_set=99))

 sentinel=pri('Hello from separate resources','en-US',sentinels=True)
 (dest/'sentinels.pri').write_bytes(sentinel)
 invalid=bytearray(sentinel)
 toc,data=struct.unpack_from('<II',invalid,16)
 offset=struct.unpack_from('<I',invalid,toc+2*32+24)[0]
 struct.pack_into('<H',invalid,data+offset+32+32+7*8+4,0)
 (dest/'referenced-empty-decision.pri').write_bytes(invalid)
 (dest/'app-file.pri').write_bytes(pri('Assets/test image.png', key='Image', value_kind=5))
 (dest/'app-binary.pri').write_bytes(pri('', key='Binary', value_kind=2, payload=b'XBF\0synthetic binary'))
 target=target_sizes()
 alternate=pri('unplated','UNPLATED',kind=7,key='Alternate')
 (dest/'target-size.pri').write_bytes(target)
 (dest/'alternate-form.pri').write_bytes(alternate)
 (dest/'application.pri').write_bytes(merge(pri('Application fallback'),target,alternate,
     pri('',key='Binary',value_kind=2,payload=b'XBF\0synthetic binary'),
     pri('Assets/not-shipped.dat',key='MissingFile',value_kind=5)))
 for name,value in [('missing','Assets/missing.png'),('unicode-alias','Assets/ΟΣ'),('traversal','../outside'),('absolute','/outside'),
                    ('drive','C:\\outside'),('nul','Assets/test image.png\0extra'),
                    ('trailing-dot','Assets/missing.png.'),('trailing-space','Assets/missing.png '),
                    ('directory-dot','Assets./missing.png'),('directory-space','Assets /missing.png'),
                    ('short-leaf','Assets/miss~ZDP.png'),('short-parent','Assets/long~ABC/missing.png')]:
  (dest/('file-'+name+'.pri')).write_bytes(pri(value,key='Image',value_kind=5))
 for name,raw in [('utf8',b'\xff\0'),('unterminated',b'Assets/test image.png')]:
  (dest/('file-'+name+'.pri')).write_bytes(pri('',key='Image',value_kind=5,payload=raw))
 (dest/'target-invalid.pri').write_bytes(pri('invalid','1025',kind=4))
 (dest/'alternate-invalid.pri').write_bytes(pri('invalid','PLATED',kind=7))
 invalid=bytearray(sentinel)
 offset=struct.unpack_from('<I',invalid,toc+1*32+24)[0]
 struct.pack_into('<H',invalid,data+offset+32+74,0)
 (dest/'referenced-empty-qualifier.pri').write_bytes(invalid)
