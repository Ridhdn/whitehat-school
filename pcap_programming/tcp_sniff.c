#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>   
#include "myheader.h"

// 캡처된 패킷 번호를 세기 위한 전역 변수
int packet_count = 0;

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                 const u_char *packet)
{
    // 패킷 번호 + 1
    packet_count++;

    // packet을 ethernet_header 구조체로 캐스팅
    // 구조체 필드 순서와 크기가 실제 Ethernet 프레임 구조와 일치하기 때문에
    // 캐스팅만으로 각 변수에 데이터들이 올바르게 저장됨
    ethernet_header *eth = (ethernet_header *)packet;

    // 패킷 빅 엔디안로 저장되어 있으므로
    // ntohs()를 사용하여 리틀 엔디언으로 변환 후 저장해준다.
    unsigned short eth_type = ntohs(eth->type);

    printf("\n========== Packet #%d ==========\n", packet_count);

    // Ethernet 헤더: 출발지/목적지 MAC 주소 출력
    printf("[Ethernet Header]\n");
    printf("  Src MAC : %02x:%02x:%02x:%02x:%02x:%02x\n",
        eth->src_MAC[0], eth->src_MAC[1], eth->src_MAC[2],
        eth->src_MAC[3], eth->src_MAC[4], eth->src_MAC[5]);
    printf("  Dst MAC : %02x:%02x:%02x:%02x:%02x:%02x\n",
        eth->dest_MAC[0], eth->dest_MAC[1], eth->dest_MAC[2],
        eth->dest_MAC[3], eth->dest_MAC[4], eth->dest_MAC[5]);

    if (eth_type == 0x0800) {  // IPv4 패킷인 경우만 IP 헤더 파싱

        // packet 포인터에 Ethernet 헤더 크기(14바이트)만큼 더해
        // IP 헤더가 시작되는 위치를 ip_header 구조체로 캐스팅
        ip_header *ip = (ip_header *)(packet + sizeof(ethernet_header));

        printf("[IP Header]\n");
        // inet_ntoa(): 4바이트 정수 형태의 IP 주소를 점 표기법 문자열로 변환
        printf("  Src IP  : %s\n", inet_ntoa(ip->ip_srcaddr));
        printf("  Dst IP  : %s\n", inet_ntoa(ip->ip_dstaddr));

        // ip_header_len은 4바이트 단위이므로 4를 곱해 실제 바이트 길이로 변환
        int ip_hlen = ip->ip_header_len * 4;

        // IP 헤더의 protocol 필드 값으로 분류 - TCP일 경우만 필드 값 출력
        switch (ip->ip_protocol) {
            case IPPROTO_TCP: {
                // packet 포인터에 Ethernet+IP 헤더 길이만큼 더해
                // TCP 헤더가 시작되는 위치를 tcp_header 구조체로 캐스팅
                tcp_header *tcp = (tcp_header *)(packet + sizeof(ethernet_header) + ip_hlen);

                printf("[TCP Header]\n");
                // 포트 번호도 빅엔디언으로 저장 되어있기 때문에 
                // ntohs()로 변환 후 출력
                printf("  Src Port: %d\n", ntohs(tcp->src_port));
                printf("  Dst Port: %d\n", ntohs(tcp->dest_port));

                // flags 필드(1바이트)의 각 비트를 AND 연산으로 검사하여
                // 설정된 TCP 플래그 출력
                printf("  Flags   : ");
                if (tcp->flags & TH_SYN) printf("SYN ");
                if (tcp->flags & TH_ACK) printf("ACK ");
                if (tcp->flags & TH_FIN) printf("FIN ");
                if (tcp->flags & TH_RST) printf("RST ");
                if (tcp->flags & TH_PSH) printf("PSH ");
                if (tcp->flags & TH_URG) printf("URG ");
                printf("\n");

                // data_offset도 4바이트 단위 값이므로 4를 곱해 실제 TCP 헤더 길이 계산
                int tcp_hlen = tcp->data_offset * 4;

                // Ethernet + IP + TCP 헤더를 모두 합한 전체 헤더 길이
                int headers_len = sizeof(ethernet_header) + ip_hlen + tcp_hlen;

                // 헤더 다음 위치부터 payload
                const unsigned char *payload = packet + headers_len;

                // payload 길이: 패킷 전체 길이- 총 헤더 길이
                int payload_len = header->len - headers_len;

                printf("[HTTP Message]\n");
                if (payload_len > 0) {
                    // 출력 가능한 ASCII 문자(32~126)와 개행 문자는 그대로 출력
                    // 그 외 제어 문자는 화면이 깨지지 않도록 '.'으로 대체
                    for (int i = 0; i < payload_len; i++) {
                        if ((payload[i] >= 32 && payload[i] <= 126) || payload[i] == '\n' || payload[i] == '\r')
                            putchar(payload[i]);
                        else
                            putchar('.');
                    }
                    printf("\n");
                } else {
                    // payload가 없으면 (no message)로 출력 
                    printf("  (no message)\n");
                }
                break;
            }
            // TCP 이외의 프로토콜 사용 시 사용 프로토콜만 추력
            case IPPROTO_UDP:
                printf("[Protocol] UDP\n");
                break;
            case IPPROTO_ICMP:
                printf("[Protocol] ICMP\n");
                break;
            default:
                // TCP/UDP/ICMP 외의 프로토콜은 번호 그대로 출력
                printf("[Protocol] Other (%d)\n", ip->ip_protocol);
                break;
        }
    } else if (eth_type == 0x0806) {
        // 0x0806 = ARP
        printf("[Protocol] ARP\n");
    } else if (eth_type == 0x86DD) {
        // 0x86DD = IPv6
        printf("[Protocol] IPv6\n");
    } else {
        // 그 외 알 수 없는 EtherType
        printf("[Protocol] Unknown (0x%04x)\n", eth_type);
    }
}

int main(int argc, char *argv[])
{
    // 캡쳐할 인터페이스 이름을 저장할 버퍼
    char dev[64];
    printf("캡처할 인터페이스 입력: ");
    // 캡쳐할 인터페이스 이름을 입력 받음
    scanf("%63s", dev);

    // 에러 메시지 저장할 에러 버퍼
    char errbuf[PCAP_ERRBUF_SIZE];

    // pcap_open_live()의 반환값을 담을 캡처 핸들
    pcap_t *handle;


    // // 인터페이스를 열어 패킷 캡처가 가능한 상태로 만듦
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    
    // 인터페이스 열기 실패 시에 에러 메시지 출력 후 비정상 종료
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
        return 1;
    }

    printf("Listening on %s...\n", dev);
    // 패킷 캡쳐 시작(무한 캡쳐)
    pcap_loop(handle, -1, got_packet, NULL);

    // 캡쳐 종료 후 정리
    pcap_close(handle);
    return 0;
}