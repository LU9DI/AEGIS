// AEGIS native data-plane prototype benchmark (research only, no protocol claim)
// Arms: direct echo | 3-hop relay splice (zero-copy) | 3-hop copy | 3-hop AEAD
// AEAD arm: ChaCha20-Poly1305 EVP pass per layer per frame (3 client + 1/relay,
// both directions = 12 passes/frame round trip), tag computed, verify omitted.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int MODE;static int HOPS=3;static int CIPHER=0; //0 direct 1 splice 2 copy 3 aead
static int FRAME=65536;
static double RATE_BPS=0; // token bucket bytes/s, 0=off
static int RTT_MS=0;
static long WINDOW_BYTES=1L<<26;

static double now_s(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static int read_exact(int fd,void*b,size_t n){size_t o=0;while(o<n){ssize_t r=recv(fd,(char*)b+o,n-o,0);if(r<=0)return -1;o+=r;}return 0;}
static int write_all(int fd,const void*b,size_t n){size_t o=0;while(o<n){ssize_t r=send(fd,(const char*)b+o,n-o,MSG_NOSIGNAL);if(r<=0)return -1;o+=r;}return 0;}
static void tune(int fd){int one=1,buf=4<<20;setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one);setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&buf,sizeof buf);setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&buf,sizeof buf);}

// token bucket (per sender)
typedef struct{double next;} bucket_t;
static void pace(bucket_t*b,size_t n){if(!RATE_BPS)return;double t=now_s();if(b->next<t)b->next=t;b->next+=n/RATE_BPS;double d=b->next-t;if(d>0){struct timespec ts={(time_t)d,(long)((d-(time_t)d)*1e9)};nanosleep(&ts,NULL);}}

static unsigned char KEY[32]={1,2,3,4};
static void aead_pass(unsigned char*buf,int len,uint64_t seq){
  EVP_CIPHER_CTX*ctx=EVP_CIPHER_CTX_new();unsigned char nonce[12]={0};memcpy(nonce,&seq,8);
  int outl;unsigned char tag[16];
  EVP_EncryptInit_ex(ctx,CIPHER?EVP_aes_256_gcm():EVP_chacha20_poly1305(),NULL,NULL,NULL);
  EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_SET_IVLEN,12,NULL);
  EVP_EncryptInit_ex(ctx,NULL,NULL,KEY,nonce);
  EVP_EncryptUpdate(ctx,buf,&outl,buf,len);
  EVP_EncryptFinal_ex(ctx,buf+len,&outl);
  EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,tag);
  EVP_CIPHER_CTX_free(ctx);
}

typedef struct{int in,out,passes;} pump_arg;
// delay queue for echo (WAN RTT emulation, pipelined)
typedef struct{unsigned char*buf;int len;double release;} qitem;
static qitem QUEUE[256];static int qh,qt;static pthread_mutex_t qm=PTHREAD_MUTEX_INITIALIZER;static pthread_cond_t qc=PTHREAD_COND_INITIALIZER;static int echo_out_fd;
static void* echo_writer(void*arg){(void)arg;bucket_t bk={0};
  for(;;){pthread_mutex_lock(&qm);while(qh==qt)pthread_cond_wait(&qc,&qm);qitem it=QUEUE[qh];qh=(qh+1)%256;pthread_mutex_unlock(&qm);
    double d=it.release-now_s();if(d>0){struct timespec ts={(time_t)d,(long)((d-(time_t)d)*1e9)};nanosleep(&ts,NULL);}
    pace(&bk,it.len);if(write_all(echo_out_fd,it.buf,it.len))return NULL;free(it.buf);}
  return NULL;}

static void* pump(void*arg){pump_arg*a=arg;bucket_t bk={0};
  if(MODE==1){int p[2];pipe(p);for(;;){ssize_t n=splice(a->in,NULL,p[1],NULL,1<<20,0);if(n<=0)break;ssize_t o=0;while(o<n){ssize_t m=splice(p[0],NULL,a->out,NULL,n-o,0);if(m<=0)goto done;o+=m;}}done:close(p[0]);close(p[1]);}
  else{unsigned char*buf=malloc(FRAME);uint64_t seq=0;
    for(;;){ // frame-exact for aead; copy also frame-exact for comparability
      ssize_t first=recv(a->in,buf,FRAME,0);if(first<=0)break;
      int len=first; // partial frame only at stream tail in our workload (payload multiple of frame)
      while(len<FRAME){ssize_t r=recv(a->in,buf+len,FRAME-len,0);if(r<=0)break;len+=r;}
      if(MODE==3)for(int i=0;i<a->passes;i++)aead_pass(buf,len,seq);
      seq++;if(write_all(a->out,buf,len))break;}
    free(buf);}
  shutdown(a->out,SHUT_WR);return NULL;}

static int listen_port(int*port){int fd=socket(AF_INET,SOCK_STREAM,0);int one=1;setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in ad={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=0};
  bind(fd,(void*)&ad,sizeof ad);listen(fd,16);socklen_t l=sizeof ad;getsockname(fd,(void*)&ad,&l);*port=ntohs(ad.sin_port);return fd;}
static int connect_port(int port){int fd=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in ad={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(port)};connect(fd,(void*)&ad,sizeof ad);tune(fd);return fd;}

static int echo_port,relay_port[3];
static void* echo_conn(void*arg){int c=(long)arg;tune(c);echo_out_fd=c;
    if(RTT_MS){pthread_t th;pthread_create(&th,NULL,echo_writer,NULL);pthread_detach(th);
      unsigned char*buf;while((buf=malloc(FRAME))){ssize_t n=recv(c,buf,FRAME,0);if(n<=0){free(buf);break;}
        int len=n;while(len<FRAME){ssize_t r=recv(c,buf+len,FRAME-len,0);if(r<=0)break;len+=r;}
        pthread_mutex_lock(&qm);QUEUE[qt]=(qitem){buf,len,now_s()+RTT_MS/1000.0};qt=(qt+1)%256;pthread_cond_signal(&qc);pthread_mutex_unlock(&qm);}}
    else{pump_arg a={c,c,0};if(MODE==0){int save=MODE;MODE=1;pump(&a);MODE=save;}else pump(&a);}close(c);return NULL;}
static void* echo_srv(void*arg){(void)arg;int ls=listen_port(&echo_port);
  for(;;){int c=accept(ls,NULL,NULL);pthread_t t;pthread_create(&t,NULL,echo_conn,(void*)(long)c);pthread_detach(t);}return NULL;}
static long relay_idx_global;
typedef struct{int c;long idx;} relay_conn_arg;
static void* relay_conn(void*arg){relay_conn_arg*ra=arg;int c=ra->c;long idx=ra->idx;free(ra);tune(c);int next=(idx==HOPS-1)?echo_port:relay_port[idx+1];
    // next relay may not be listening yet on first trial setup; retry briefly
    int up=-1;for(int i=0;i<100;i++){up=connect_port(next);if(up>=0){struct sockaddr_in ad;socklen_t l=sizeof ad;if(getpeername(up,(void*)&ad,&l)==0)break;close(up);up=-1;}usleep(10000);}
    pump_arg a={c,up,1};pump_arg*b=malloc(sizeof*b);*b=(pump_arg){up,c,1};pthread_t th;pthread_create(&th,NULL,pump,b);pthread_detach(th);pump(&a);close(c);close(up);return NULL;}
static void* relay_srv(void*arg){long idx=(long)arg;int ls=listen_port(&relay_port[idx]);
  for(;;){int c=accept(ls,NULL,NULL);relay_conn_arg*ra=malloc(sizeof*ra);ra->c=c;ra->idx=idx;pthread_t t;pthread_create(&t,NULL,relay_conn,ra);pthread_detach(t);}return NULL;}

static long PAYLOAD;static sem_t credit;static int client_fd;static int send_err;static int STREAMS=1;static int TARGET_PORT;static long stream_bad;
typedef struct{int fd;long payload;} stream_arg;
static void* sender(void*arg){stream_arg*sa=arg;unsigned char*buf=malloc(FRAME);bucket_t bk={0};uint64_t seq=0;
  for(long sent=0;sent<sa->payload;sent+=FRAME,seq++){
    memset(buf,(int)(seq&0xff),FRAME);
    if(MODE==3)for(int i=0;i<HOPS;i++)aead_pass(buf,FRAME,seq);
    pace(&bk,FRAME);if(write_all(sa->fd,buf,FRAME)){send_err=1;break;}}
  free(buf);return NULL;}
static void* stream_run(void*arg){stream_arg*sa=arg;sa->fd=connect_port(TARGET_PORT);
  pthread_t st;pthread_create(&st,NULL,sender,sa);
  unsigned char*buf=malloc(FRAME);long got=0;uint64_t seq=0;
  while(got<sa->payload){if(read_exact(sa->fd,buf,FRAME))break;
    if(MODE==3)for(int i=0;i<HOPS;i++)aead_pass(buf,FRAME,seq);
    if(buf[0]!=(seq&0xff)||buf[FRAME-1]!=(seq&0xff))__sync_fetch_and_add(&stream_bad,1);
    seq++;got+=FRAME;}
  pthread_join(st,NULL);close(sa->fd);free(buf);return NULL;}

int main(int argc,char**argv){
  const char*mode=argv[1];PAYLOAD=atol(argv[2]);FRAME=atoi(argv[3]);int trials=atoi(argv[4]);
  if(argc>5)RATE_BPS=atof(argv[5])*1e6/8; if(argc>6)RTT_MS=atoi(argv[6]); if(argc>7)WINDOW_BYTES=atol(argv[7])*1024; if(argc>8)HOPS=atoi(argv[8]); if(argc>9)CIPHER=atoi(argv[9]); if(argc>10)STREAMS=atoi(argv[10]);
  MODE=!strcmp(mode,"direct")?0:!strcmp(mode,"splice")?1:!strcmp(mode,"copy")?2:3;
  pthread_t th;pthread_create(&th,NULL,echo_srv,NULL);
  while(!echo_port)usleep(1000);
  if(MODE){for(long i=HOPS-1;i>=0;i--){pthread_create(&th,NULL,relay_srv,(void*)i);usleep(50000);}}
  int target=MODE?relay_port[0]:echo_port;
  for(int t=0;t<trials;t++){
    send_err=0;stream_bad=0;TARGET_PORT=target;
    struct rusage ru0,ru1;getrusage(RUSAGE_SELF,&ru0);
    double start=now_s();
    pthread_t ths[16];stream_arg sas[16];
    for(int i=0;i<STREAMS;i++){sas[i]=(stream_arg){0,PAYLOAD/STREAMS};pthread_create(&ths[i],NULL,stream_run,&sas[i]);}
    for(int i=0;i<STREAMS;i++)pthread_join(ths[i],NULL);
    double el=now_s()-start;
    getrusage(RUSAGE_SELF,&ru1);
    double cpu=(ru1.ru_utime.tv_sec-ru0.ru_utime.tv_sec)+(ru1.ru_utime.tv_usec-ru0.ru_utime.tv_usec)/1e6
              +(ru1.ru_stime.tv_sec-ru0.ru_stime.tv_sec)+(ru1.ru_stime.tv_usec-ru0.ru_stime.tv_usec)/1e6;
    printf("%s trial=%d payload=%ld frame=%d hops=%d cipher=%d streams=%d goodput_Mbps=%.1f cpu_s=%.3f cpu_per_Gb=%.3f bad=%ld err=%d\n",
      mode,t,PAYLOAD,FRAME,HOPS,CIPHER,STREAMS,PAYLOAD*8/el/1e6,cpu,cpu/(PAYLOAD*8/1e9),stream_bad,send_err);fflush(stdout);
    usleep(100000);}
  return 0;}
