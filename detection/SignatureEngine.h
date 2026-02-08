#pragma once
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <mutex>
#include <chrono>
#include "../xdp/src/Packet.h"
#include "../database/DatabaseManager.h"
#include "../alerts/AlertManager.h"
#include "netinet/in.h"

enum AttackId
{
    ATTACK_ARP_SPOOFING = 1,
    ATTACK_EVIL_TWIN = 2,
    ATTACK_IP_SPOOFING = 3,
    ATTACK_DNS_HIJACKING = 4,
    ATTACK_DHCP_SPOOFING = 5,
    ATTACK_DOS_SYN_FLOOD = 6
};

class SignatureEngine
{
public:
  SignatureEngine(DatabaseManager& db);
  void LoadSignatures();
  void Proccess(Packet& packet);

private:
  DatabaseManager& db_;
  struct Signature
  {
      int id;
      std::string name;
      std::string protocol;  // "TCP", "UDP", "ICMP", "ARP", or empty for all
      bool isEnabled;
      std::string action;    // "ALERT", "BLOCK", "DROP", "LOG"
      int threshold_count;
      int threshold_window_seconds;
  };
  std::map<int, Signature> signatures_;
  std::mutex signatures_mutex_;

  // Track events for threshold-based detection (e.g., SYN flood)
  struct EventTracker {
      std::vector<std::chrono::steady_clock::time_point> timestamps;
      std::mutex mutex;
  };

  std::unordered_map<std::string, EventTracker> event_trackers_;  // Key: "IP:port" or "IP"
  std::mutex trackers_mutex_;
  bool DoesSignatureExist(int id);
  bool MatchProtocol(const Signature& sig, const Packet& packet);

  // Detection methods for different attack types
  void DetectSynFlood(const Packet& packet, const Signature& sig);
  void DetectDnsHijacking(const Packet& packet, const Signature& sig);
  void DetectIpSpoofing(const Packet& packet, const Signature& sig);
  
  // Helper methods
  void TakeAction(const Signature& sig, const std::string& attacker_ip, const std::string& message);
  bool CheckThreshold(const std::string& key, int threshold_count, int window_seconds);
  void RecordEvent(const std::string& key);
};

 


/*
add in attackid 
//,
    //ATTACK_DOS_UDP_FLOOD = 7,
    //ATTACK_DOS_ICMP_FLOOD = 8,
    //ATTACK_PORT_SCAN = 9
    
basically what im thinking of doing is 
getting the signatures from the website as a json file
and storing it as a class inside a map with the id as key
also i want the load signatures to run in a thread and get notified when 
there is a change in the file, and update the signatures map accordingly
there is a problem where we have thresholds but its only needed in dos so i dont know
what to do with it now

this way we can disable/ enable attacks in the gui.
we dont really need a signature file really because we have a set number of
attacks we want to detect and we are detecting them with specific code
we just need the signature file to see if they are enabled or not and what action to take

//temporary i dont really know what to do here
    struct Signature 
    {
      int id;
      std::string name;
      std::string protocol; // "TCP", "UDP", etc.

      bool isEnabled;
      std::string action;   // "ALERT" or "BLOCK" "DROP" "LOG"
      u_int16_t src_port;    // Source port to match
      uint16_t dst_port;    // Destination port to match
      int threshold_count;  // Number of events to trigger action
      int threshold_window_seconds; // Time window in seconds
    };

    std::vector<Signature> signatures_;
*/

/* Example of a Snort signature format:
//action protocol src_ip src_port -> dst_ip dst_port (options)
  alert tcp any any -> any 80 (
      msg:"Possible HTTP GET request";
      flow:to_server,established;
      content:"GET";
      http_method;
      sid:1000001;
      rev:1;
  )
*/