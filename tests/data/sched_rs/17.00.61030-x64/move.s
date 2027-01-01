00000000 mov dword ptr [rcx], r8d
00000003 mov dword ptr [rdx], r9d
00000006 mov eax, dword ptr [rcx + 8]
00000009 lea edx, [rax + rax*2]
0000000c add edx, dword ptr [rcx + 0xc]
0000000f mov dword ptr [rcx + 4], edx
00000012 ret 
