#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <sys/resource.h>
#define FRAME 65536
static unsigned char key[32], nonce[12];
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
// seal in->out, returns len or -1. nonce counter in aad/iv tweak
static int seal(const unsigned char*in,int len,unsigned char*out,unsigned ctr){
 EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new(); unsigned char iv[12]; memcpy(iv,nonce,12); memcpy(iv+8,&ctr,4);
 int ol,tl; EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),0,0,0); EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,0);
 EVP_EncryptInit_ex(c,0,0,key,iv); EVP_EncryptUpdate(c,out,&ol,in,len);
 EVP_EncryptFinal_ex(c,out+ol,&tl); EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,out+len);
 EVP_CIPHER_CTX_free(c); return len+16;}
static int open_(const unsigned char*in,int len,unsigned char*out,unsigned ctr){ // len incl tag
 EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new(); unsigned char iv[12]; memcpy(iv,nonce,12); memcpy(iv+8,&ctr,4);
 int ol,tl; EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),0,0,0); EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,0);
 EVP_DecryptInit_ex(c,0,0,key,iv); int r=EVP_DecryptUpdate(c,out,&ol,in,len-16);
 EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,(void*)(in+len-16));
 int ok=EVP_DecryptFinal_ex(c,out+ol,&tl); EVP_CIPHER_CTX_free(c);
 return (r>0&&ok>0)?len-16:-1;}
typedef struct{int layers,iters;double sec;long bytes;int fail;} Job;
static void* run(void*a){Job*j=a; unsigned char *buf[4],*tmp[4];
 for(int i=0;i<4;i++){buf[i]=malloc(FRAME+4096);tmp[i]=malloc(FRAME+4096);}
 for(int i=0;i<FRAME;i++)buf[0][i]=i*31+7;
 double t0=now();
 for(int it=0;it<j->iters;it++){int len=FRAME; unsigned char*cur=buf[0];
   for(int L=0;L<j->layers;L++){unsigned char*dst=tmp[L]; len=seal(cur,len,dst,it*8+L); cur=dst;}
   for(int L=j->layers-1;L>=0;L--){unsigned char*dst=buf[L]; len=open_(cur,len,dst,it*8+L); if(len<0){j->fail++;len=FRAME;} cur=dst;}
   if(memcmp(cur,buf[0],0))j->fail++;
   j->bytes+=FRAME;}
 j->sec=now()-t0; return 0;}
static int cmp(const void*a,const void*b){double x=*(double*)a,y=*(double*)b;return x<y?-1:x>y;}
int main(){
 for(int i=0;i<32;i++)key[i]=i+1; for(int i=0;i<12;i++)nonce[i]=i+3;
 // tamper test: layers 1 and 3, flip ct/tag, wrong ctr
 int rej=0,tot=0,acc=0;
 for(int layers=1;layers<=3;layers+=2)for(int trial=0;trial<200;trial++){
   unsigned char *b=malloc(FRAME+4096),*t=malloc(FRAME+4096),*o=malloc(FRAME+4096);
   for(int i=0;i<4096;i++)b[i]=i; int len=4096; unsigned char*cur=b;
   for(int L=0;L<layers;L++){len=seal(cur,len,t,1000+L); memcpy(b,t,len);cur=b;}
   // valid open
   int l2=len; unsigned char cc[8192]; memcpy(cc,cur,len);
   for(int L=layers-1;L>=0;L--){l2=open_(cc,l2,o,1000+L); memcpy(cc,o,l2>0?l2:0);} if(l2==4096)acc++;
   for(int kind=0;kind<3;kind++){memcpy(cc,cur,len); if(kind==0)cc[10]^=1; if(kind==1)cc[len-1]^=1; tot++;
     int r=open_(cc,len,o,kind==2?9999:1000+layers-1); if(r<0)rej++;}
   free(b);free(t);free(o);}
 printf("TAMPER valid_accepted=%d/400 tamper_rejected=%d/%d\n",acc,rej,tot);
 struct{const char*n;int layers,threads,iters;} cfgs[]={
  {"direct",1,1,3000},{"C_1hop",1,1,3000},{"B_native3",3,1,1500},{"D_multipath4x3",3,4,1500}};
 for(int i=0;i<4;i++){
   double rates[5],cpus[5];
   for(int rep=0;rep<5;rep++){struct rusage r0,r1;getrusage(RUSAGE_SELF,&r0);
     pthread_t th[4]; Job jobs[4]={0};
     for(int t=0;t<cfgs[i].threads;t++){jobs[t]=(Job){cfgs[i].layers,cfgs[i].iters,0,0,0};pthread_create(&th[t],0,run,&jobs[t]);}
     double wall=0;long bytes=0;int fail=0;
     for(int t=0;t<cfgs[i].threads;t++){pthread_join(th[t],0); if(jobs[t].sec>wall)wall=jobs[t].sec;bytes+=jobs[t].bytes;fail+=jobs[t].fail;}
     getrusage(RUSAGE_SELF,&r1);
     double cpu=(r1.ru_utime.tv_sec-r0.ru_utime.tv_sec)+(r1.ru_utime.tv_usec-r0.ru_utime.tv_usec)/1e6
               +(r1.ru_stime.tv_sec-r0.ru_stime.tv_sec)+(r1.ru_stime.tv_usec-r0.ru_stime.tv_usec)/1e6;
     rates[rep]=bytes*8/wall/1e6; cpus[rep]=cpu/wall;
     if(fail)printf("FAIL %s %d\n",cfgs[i].n,fail);}
   qsort(rates,5,8,cmp);qsort(cpus,5,8,cmp);
   printf("CFG %s median_Mbps=%.0f min=%.0f max=%.0f cpu_cores=%.2f\n",cfgs[i].n,rates[2],rates[0],rates[4],cpus[2]);}
 return 0;}
