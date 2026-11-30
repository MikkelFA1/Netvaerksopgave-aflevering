from urllib.request import urlopen
from time import perf_counter
import json

url = "http://10.77.0.20:8000"
start = perf_counter()

with urlopen(url, timeout=3) as response:
    data = response.read()
    result = {
        "url": url,
        "statuskode": response.status,
        "svartid_ms": round((perf_counter()-start)*1000, 3),
        "antal_bytes": len(data)
    }

print(json.dumps(result, indent=4))
