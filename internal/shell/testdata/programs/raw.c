static long sys(long n,long a,long b,long c){long r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");return r;}
static const char m[]="raw hello\n";
void _start(void){ sys(1,1,(long)m,sizeof m-1); sys(60,0,0,0); for(;;); }
