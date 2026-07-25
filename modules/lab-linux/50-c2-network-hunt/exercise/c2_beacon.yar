rule c2_beacon
{
  meta:
    author = "cyberlab"
    description = "Benign lab beacon rule -- matches the HTTP indicators in c2_hunt.pcap (no live malware)"
    reference = "cyberlab-training-lab"
  strings:
    $req  = "GET /beacon HTTP" ascii
    $host = "Host: benign.lab.local" ascii
    $ua   = "User-Agent: lab-agent/1.0" ascii
    $mark = "LAB_BENIGN_MARKER_v1" ascii
  condition:
    2 of ($req, $host, $ua) or $mark
}
