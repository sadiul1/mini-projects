import socket
import dnslib

monitoring = True
SINKHOLE_IP = "127.0.0.1"
upsteamDNSIP = ("192.168.1.1", 53)
listeningSock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) # creates a UDP IPv4 socket called listeningSock
forwardingSock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) 
try:
    listeningSock.bind(("0.0.0.0", 5354))                            # binds the "listeningSock" socket to port 5354 and listens to all IP's
    forwardingSock.bind(("0.0.0.0", 0))                            # binds the "listeningSock" socket to port 5354 and listens to all IP's

    while monitoring:
        blockFlag = False
        data, addr = listeningSock.recvfrom(512)                         # puts the raw byte of the DNS query into "data" and the IP address/port number into "addr"
        dnsQuery = dnslib.DNSRecord.parse(data)                 # parses through the raw DNS query
        domainName = str(dnsQuery.q.qname)                      # gets the domain name of the query and turns it into a string

        with open("blockList", "r") as bl:
            print("file opened")
            for line in bl:
                line = line.strip()                                       # removes white spaces
                line = line.lower()                                       # turns everything lowercase
                if domainName.rstrip('.').strip().lower() == line:        # normalizes the domain name to match the line of the blockList file
                    print("BLOCKED SITE")
                    blockedAddyRR = dnslib.RR(line, dnslib.QTYPE.A, rdata=dnslib.A("0.0.0.0"))        # create the RR that holds the sinkhole IP here
                    response = dnsQuery.reply()                                                         # builds a DNSRecord with the same header and question field as the initial captured query
                    response.add_answer(blockedAddyRR)                                                  # this adds the answer (or RR) portion of the DNSRecord to our response veraiable
                    rawBlockedResponse = response.pack()                                                # packs our DNSRecord into its raw byte format ready to be sent over a socket
                    sentBytes = listeningSock.sendto(rawBlockedResponse, addr)                                   # sends the raw packet of our DNS resonse to the client and records how many bytes were successfully sent into sentBytes variable
                    print("domain was blocked! :3")
                    blockFlag = True
                    break
        if not blockFlag:
            print("domain was not blocked!")
            originalQuery = dnsQuery.pack()
            forwardingSock.sendto(originalQuery, upsteamDNSIP)

            upstreamResponseData, upstreamResponseAddy = forwardingSock.recvfrom(512)
            listeningSock.sendto(upstreamResponseData, addr)            
        #f
        
except Exception as e:
    print("ERROR: ", e)
        


