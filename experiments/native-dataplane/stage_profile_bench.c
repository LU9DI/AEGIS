// Stage profile at the 1 Gb/s profile + chunk sweep (Gemini gate, #188 follow-up).
// No perf(1) in this VM: per-stage clock_gettime timers + folded-stack output
// (flamegraph.pl-compatible) instead of sampled stacks. Declared as such.
// Stages per chunk: memcpy, AEAD seal x layers, AEAD open x layers (tag
// verified), socketpair write+read syscall, FEC parity encode (GF(256)
// multiply-add, r passes). Modes: EVP ctx reused vs ctx-per-frame.
// Reports: throughput, us/chunk, and each stage as % of the 1 Gb/s budget
// (chunk_bits/1e9 seconds) = CPU cores needed at 1 Gb/s for that stage.
// Synthetic payload, fixed test key, no secrets, no network.
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/resource.h>
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static unsigned char key[32],nonce[12];
static const EVP_CIPHER* CIPHER; static int REUSE; static EVP_CIPHER_CTX *CTX;
static int seal(const unsigned char*in,int len,unsigned char*out,unsigned ctr){
 EVP_CIPHER_CTX*c=REUSE?CTX:EVP_CIPHER_CTX_new(); unsigned char iv[12];
 memcpy(iv,nonce,12); memcpy(iv+8,&ctr,4); int ol,tl;
 EVP_EncryptInit_ex(c,CIPHER,0,0,0); EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,0);
 if(CIPHER==EVP_chacha20_poly1305())EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_SET_IVLEN,12,0);
 EVP_EncryptInit_ex(c,0,0,key,iv); EVP_EncryptUpdate(c,out,&ol,in,len);
 EVP_EncryptFinal_ex(c,out+ol,&tl);
 EVP_CIPHER_CTX_ctrl(c,CIPHER==EVP_aes_256_gcm()?EVP_CTRL_GCM_GET_TAG:EVP_CTRL_AEAD_GET_TAG,16,out+len);
 if(!REUSE)EVP_CIPHER_CTX_free(c); return len+16;}
static int open_(const unsigned char*in,int len,unsigned char*out,unsigned ctr){
 EVP_CIPHER_CTX*c=REUSE?CTX:EVP_CIPHER_CTX_new(); unsigned char iv[12];
 memcpy(iv,nonce,12); memcpy(iv+8,&ctr,4); int ol,tl;
 EVP_DecryptInit_ex(c,CIPHER,0,0,0); EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,0);
 if(CIPHER==EVP_chacha20_poly1305())EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_SET_IVLEN,12,0);
 EVP_DecryptInit_ex(c,0,0,key,iv); int r=EVP_DecryptUpdate(c,out,&ol,in,len-16);
 EVP_CIPHER_CTX_ctrl(c,CIPHER==EVP_aes_256_gcm()?EVP_CTRL_GCM_SET_TAG:EVP_CTRL_AEAD_SET_TAG,16,(void*)(in+len-16));
 int ok=EVP_DecryptFinal_ex(c,out+ol,&tl); if(!REUSE)EVP_CIPHER_CTX_free(c);
 return (r>0&&ok>0)?len-16:-1;}
static unsigned char gf[256];
int main(){
 for(int i=0;i<32;i++)key[i]=i+1; for(int i=0;i<12;i++)nonce[i]=i+3;
 for(int i=0;i<256;i++)gf[i]=(i<<1)^(i&0x80?0x1d:0);
 CTX=EVP_CIPHER_CTX_new();
 int chunks[]={4096,16384,65536,262144,1048576};
 struct{const char*n;int layers;int cipher;} cfgs[]={
  {"A_chacha3",3,0},{"B_aes3",3,1},{"C_aes1",1,1},{"direct_copy",0,1}};
 int sv[2]; socketpair(AF_UNIX,SOCK_STREAM,0,sv);
 int bufsz=4<<20; setsockopt(sv[0],SOL_SOCKET,SO_SNDBUF,&bufsz,4);
 setsockopt(sv[1],SOL_SOCKET,SO_RCVBUF,&bufsz,4);
 for(int ci=0;ci<5;ci++){int chunk=chunks[ci];
  unsigned char *a=malloc(chunk+4096),*b=malloc(chunk+4096),*c=malloc(chunk+4096),*par=malloc(chunk);
  for(int i=0;i<chunk;i++)a[i]=i*31+7;
  long iters=chunk>=262144?400:(chunk>=65536?2000:8000);
  for(int g=0;g<4;g++)for(int reuse=1;reuse>=0;reuse--){
   if(cfgs[g].layers==0&&!reuse)continue; REUSE=reuse;
   CIPHER=cfgs[g].cipher?EVP_aes_256_gcm():EVP_chacha20_poly1305();
   double tcopy=0,tseal=0,topen=0,tsys=0,tfec=0; int fail=0; double t0=now();
   for(long it=0;it<iters;it++){double s;
    s=now(); memcpy(b,a,chunk); tcopy+=now()-s;
    int len=chunk; unsigned char*cur=b;
    s=now(); for(int L=0;L<cfgs[g].layers;L++){len=seal(cur,len,c,it*8+L);cur=c;} tseal+=now()-s;
    s=now(); for(int L=cfgs[g].layers-1;L>=0;L--){len=open_(cur,len,b,it*8+L);cur=b;if(len<0){fail++;len=chunk;}} topen+=now()-s;
    // syscall stage: write+read one chunk on socketpair (<=64KiB only; larger
    // would block without a reader thread, reported separately as copy bound)
    if(chunk<=65536){s=now(); if(write(sv[0],a,chunk)<0)fail++;
     long got=0; while(got<chunk){long r=read(sv[1],c+got,chunk-got); if(r<=0){fail++;break;} got+=r;}
     tsys+=now()-s;}
    s=now(); memset(par,0,chunk); // FEC r=2: two GF multiply-add passes
    for(int p=0;p<2;p++)for(int i=0;i<chunk;i++)par[i]^=gf[a[i]];
    tfec+=now()-s;
   }
   double wall=now()-t0, budget=chunk*8/1e9; // seconds per chunk at 1 Gb/s
   double mbps=chunk*8*iters/wall/1e6;
   printf("CHUNK %d CFG %s reuse=%d Mb/s=%.0f us/chunk=%.1f fail=%d | %%1Gb-budget copy=%.1f seal=%.1f open=%.1f syscall=%.1f fec_r2=%.1f total=%.1f\n",
    chunk,cfgs[g].n,reuse,mbps,wall/iters*1e6,fail,
    tcopy/iters/budget*100,tseal/iters/budget*100,topen/iters/budget*100,
    tsys/iters/budget*100,tfec/iters/budget*100,(tcopy+tseal+topen+tsys)/iters/budget*100);
   // folded stacks (weights = stage microseconds, flamegraph.pl input)
   printf("FOLDED aegis;%s;chunk%d;%s;memcpy %.0f\n",cfgs[g].n,chunk,reuse?"reuse":"ctxnew",tcopy/iters*1e6);
   printf("FOLDED aegis;%s;chunk%d;%s;seal %.0f\n",cfgs[g].n,chunk,reuse?"reuse":"ctxnew",tseal/iters*1e6);
   printf("FOLDED aegis;%s;chunk%d;%s;open_verify %.0f\n",cfgs[g].n,chunk,reuse?"reuse":"ctxnew",topen/iters*1e6);
   if(chunk<=65536)printf("FOLDED aegis;%s;chunk%d;%s;syscall_write_read %.0f\n",cfgs[g].n,chunk,reuse?"reuse":"ctxnew",tsys/iters*1e6);
  }
  free(a);free(b);free(c);free(par);}
 return 0;}
