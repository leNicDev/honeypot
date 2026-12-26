#include <stdio.h>
#include <sys/socket.h>
int main(void){ puts("infected"); return socket(2,1,0); }
