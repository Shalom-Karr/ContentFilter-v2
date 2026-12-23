function Code($u, $extra) { curl.exe -s -k -m 12 -o NUL -w '%{http_code}' @extra $u }
"== ordinary sites"
foreach ($u in 'https://example.com','https://www.google.com','https://www.microsoft.com','https://github.com','https://www.wikipedia.org','https://www.amazon.com','https://www.cloudflare.com','https://www.apple.com','https://www.youtube.com','https://news.ycombinator.com','https://www.bbc.com','https://outlook.office.com','https://zoom.us','http://www.msftconnecttest.com/connecttest.txt') { "$u $(Code $u @())" }
"== straight to an address (should be 000)"
"bet365 real address: $(Code 'https://bet365.com/' @('--resolve','bet365.com:443:5.226.179.10'))"
"bet365 real address, http: $(Code 'http://5.226.179.10/' @())"
"unknown address: $(Code 'https://93.184.215.14/' @())"
"== local network"
"test server 10.0.2.2: $(Code 'http://10.0.2.2:8799/' @())"
"Windows thinks it is online: $((Get-NetConnectionProfile).IPv4Connectivity)"
