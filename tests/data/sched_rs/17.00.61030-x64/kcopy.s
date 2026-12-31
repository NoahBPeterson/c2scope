00000000 mov qword ptr [rsp + 0x10], rbx
00000005 push rdi
00000006 sub rsp, 0x20
0000000a mov rdi, rcx
0000000d lea rcx, [rsp + 0x30]
00000012 movsxd rbx, edx
00000015 mov dword ptr [rsp + 0x30], r8d
0000001a mov dword ptr [rsp + 0x34], r9d
0000001f call 0x24
00000024 mov rcx, qword ptr [rdi]
00000027 mov rax, qword ptr [rsp + 0x30]
0000002c mov qword ptr [rcx + rbx*8], rax
00000030 lea rcx, [rsp + 0x30]
00000035 call 0x3a
0000003a mov rbx, qword ptr [rsp + 0x38]
0000003f add rsp, 0x20
00000043 pop rdi
00000044 ret 
