import json,sys,re
sys.path.insert(0,'tools')
from annot import sig, FUNCS
out=json.load(open('tools/outgoing2.json'))
send_ids={int(k) for k in out}
# incoming from CStage dispatch
inc={9:'sub_4DAA8D',10:'sub_65D2A1',12:'sub_65D0EF',13:'vtable+192',14:'vtable+200',
16:'sub_4DD3B1',18:'vtable+196',19:'vtable+220',21:'vtable+212',31:'vtable+224',
48:'sub_4BF108',53:'noop',58:'sub_6631B1',61:'sub_4DB638',64:'sub_4DB638',
65:'sub_4DB594',66:'sub_4DB677',68:'sub_4C50F2',72:'sub_4C5051',78:'sub_4DB48D',
79:'sub_4DB449',81:'sub_4DB987',91:'sub_4DB9A9',100:'sub_4DBE0A',124:'sub_4DCE4B',
125:'sub_4DB54F',188:'vtable+304',189:'sub_4DB3E7',191:'sub_4DBE57',192:'sub_4BBE30',
196:'sub_4DB622',198:'sub_4DB62D',201:'sub_4DB5DB',204:'sub_4DB643',206:'sub_50BED9',
207:'sub_5515D9',208:'sub_4DEF00',211:'sub_4DB8F5',213:'vtable+236',224:'sub_4DB992',
232:'vtable+244',235:'sub_4DBDE4',237:'sub_4DC567',240:'sub_4C5168',248:'sub_4DBE62',
250:'sub_63FA88',251:'sub_63DD3F',252:'sub_63FD1D',253:'sub_63FC3C',254:'sub_63FCE9',
256:'sub_4DB778',260:'vtable+324',263:'inline',267:'sub_4DBF1D',268:'sub_4DD5B0',
269:'sub_4DAAA7',280:'sub_4DE88D',298:'sub_4DFC86',306:'sub_5B78E7',311:'sub_4E0571',
315:'sub_4E092D',317:'sub_4DBF28',318:'sub_4DC913',319:'sub_4E11B6',320:'sub_4DC9E8',
322:'inline',326:'inline',362:'inline',363:'sub_4DBFD2',364:'sub_4DF80E',
365:'sub_4DC058',366:'sub_4DC046',367:'sub_4DC06A',374:'vtable+216',381:'sub_630792'}
# extra inbound confirmed by direct readers
extra_in={73:'CPacket<PUserInfoResult,73>::Read (sub_4374A5)',
          186:'CPacket<PTimebombServer,186>::Read (sub_43852F)',
          299:'sub_5BC339 (guild)',294:'sub_5B735C',295:'sub_5BDDF3',297:'sub_5BBBC3',
          300:'sub_5BBBB8',301:'sub_5BBC12',302:'sub_5B5A54',303:'sub_5B5A5F',
          305:'sub_5BE8B7',309:'sub_5BC7C1',312:'sub_5BD11B',314:'sub_5AF54A',316:'inline'}

lines=[]
lines.append('## A. 伺服器 → 客戶端（incoming，CStage 派發）\n')
lines.append('| id | 處理函式 | 備註 |')
lines.append('|---|---|---|')
for k in sorted(inc): lines.append('| %d | `%s` | |'%(k,inc[k]))
for k in sorted(extra_in):
    if k not in inc: lines.append('| %d | `%s` | 由 guild/其他 stage 處理 |'%(k,extra_in[k]))
lines.append('')
lines.append('## B. 客戶端 → 伺服器（outgoing，`CSendPacket` 建構點）\n')
lines.append('| id | 建構函式位址 | payload 欄位序列（依寫入順序） |')
lines.append('|---|---|---|')
for k in sorted(out, key=int):
    i=int(k); w=out[k]['writes']
    seq=' '.join(x[0] for x in w) if w else '（無資料欄位）'
    lines.append('| %d | `%s` | `%s` |'%(i, out[k]['at'], seq))
open('docs/_inventory_auto.md','w').write('\n'.join(lines)+'\n')
print('incoming',len(inc)+len([k for k in extra_in if k not in inc]),'outgoing',len(out))
