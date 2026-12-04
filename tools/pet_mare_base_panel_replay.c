/* Independent bounded arithmetic replay, not the original executable. */
#include <stdio.h>
#include <limits.h>
static void panel(int v,int s,int t,int d,int *p){
    float hp=(v*4+s+t+d)*0.01;
    p[0]=(int)hp;
    p[1]=(int)(s*0.01*1.0+t*0.01*0.1+v*0.01*0.1+d*0.01*0.05);
    p[2]=(int)(t*0.01*1.0+s*0.01*0.1+v*0.01*0.1+d*0.01*0.05);
    p[3]=(int)(d*0.01);
}
int main(void){
    int lo[4]={INT_MAX,INT_MAX,INT_MAX,INT_MAX},hi[4]={0};
    int glo[4]={INT_MAX,INT_MAX,INT_MAX,INT_MAX},ghi[4]={0};
    int sumlo=INT_MAX,sumhi=0,n=0,gn=0;
    for(int a=23;a<=27;a++)for(int b=23;b<=27;b++)
    for(int c=23;c<=27;c++)for(int d=23;d<=27;d++)
    for(int i=0;i<=10;i++)for(int j=0;j<=10-i;j++)
    for(int k=0;k<=10-i-j;k++){
        int l=10-i-j-k,p[4];
        panel(20*(a+i),20*(b+j),20*(c+k),20*(d+l),p);
        n++;
        for(int x=0;x<4;x++){if(p[x]<lo[x])lo[x]=p[x];if(p[x]>hi[x])hi[x]=p[x];}
        for(int r=450;r<=500;r++){
            float f=(float)r*0.01;
            int g[4]={(int)((float)a*f+(float)i*f),(int)((float)b*f+(float)j*f),(int)((float)c*f+(float)k*f),(int)((float)d*f+(float)l*f)};
            gn++;int sum=0;
            for(int x=0;x<4;x++){if(g[x]<glo[x])glo[x]=g[x];if(g[x]>ghi[x])ghi[x]=g[x];sum+=g[x];}
            if(sum<sumlo)sumlo=sum;
            if(sum>sumhi)sumhi=sum;
        }
    }
    printf("birth=%d growth=%d panel",n,gn);
    for(int x=0;x<4;x++)printf(" %d:%d",lo[x],hi[x]);
    printf(" raw_increment");
    for(int x=0;x<4;x++)printf(" %d:%d",glo[x],ghi[x]);
    printf(" sum %d:%d\n",sumlo,sumhi);
}
