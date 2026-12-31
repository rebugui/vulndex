"""Show how a shell saved the output of vulndex. With --must-be-utf8 anything else is an error."""

import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
encoding = 'utf-16' if data[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8'
text = data.decode(encoding, 'replace')
intact = '한글' in text or sys.argv[1].endswith('.csv')  # without findings a CSV has only its header
endings = {name: data.count(value) for name, value in (('CRLF', b'\r\n'), ('LF', b'\n'), ('CRCRLF', b'\r\r\n'))}
print(ascii(f'{sys.argv[1]}: {encoding}, name intact: {intact}, {endings}, starts with {data[:12]!r}'))
if '--must-be-utf8' in sys.argv:
    assert encoding == 'utf-8' and not data.startswith(b'\xef\xbb\xbf') and intact and not endings['CRCRLF']
