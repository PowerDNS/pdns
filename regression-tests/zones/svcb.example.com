$ORIGIN svcb.example.com.

foo     IN SVCB 0 foo1.svcb.example.com. ; AliasMode
foo1    IN SVCB 1 . alpn=h2,h3
foo     IN A 192.0.2.1 ; Should not show up in additional
foo1    IN A 192.0.2.2 ; Should show up in additional


bar     IN SVCB 1 . alpn=h2
bar     IN SVCB 3 . alpn=h3 port=1500
bar     IN SVCB 4 . alpn=h3 port="1501"
bar     IN SVCB 5 . port="8004" no-default-alpn dohpath=/dns-query{?dns} ohttp tls-supported-groups=29,23
bar     IN SVCB 6 . key00997="quoted" key0998=foo key999=bar
bar     IN AAAA 2001:db8::3:1
bar     IN AAAA 2001:db8::3:4
bar     IN A 192.0.2.1

baz     IN SVCB 0 foo1.svcb.example.net. ; AliasMode - should not trigger additional processing, the target is in another zone
