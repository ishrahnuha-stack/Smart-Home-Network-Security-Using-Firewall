#ifndef HYBRID_DNS_DETECTOR_H
#define HYBRID_DNS_DETECTOR_H
#include <string>
#include <set>
#include <map>
#include <fstream>
#include <cmath>
#include <cctype>
#include <stdexcept>
class HybridDNSDetector {
    std::set<std::string> blacklist;
public:
    struct Result { bool blacklisted=false, blocked=false; int length=0, score=0; double digitRatio=0, entropy=0; };
    static std::string normalize(std::string s) {
        for (char& c:s) c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (!s.empty() && s.back()=='.') s.pop_back();
        return s;
    }
    void loadBlacklist(const std::string& path) {
        std::ifstream f(path); if (!f) throw std::runtime_error("Cannot open "+path);
        blacklist.clear(); std::string s; while(f>>s) blacklist.insert(normalize(s));
    }
    Result analyze(std::string domain, bool bl, bool automatic, int threshold=60) const {
        Result r; domain=normalize(domain); auto label=domain.substr(0,domain.find('.'));
        r.length=static_cast<int>(label.size()); std::map<char,int> counts; int digits=0;
        for(unsigned char c:label) { ++counts[c]; if(std::isdigit(c)) ++digits; }
        if(r.length) { r.digitRatio=double(digits)/r.length; for(auto& x:counts) { double p=double(x.second)/r.length; r.entropy-=p*std::log2(p); } }
        if(bl && blacklist.count(domain)) { r.blacklisted=r.blocked=true; r.score=100; return r; }
        if(automatic) { r.score=(r.length>=20?20:0)+(r.digitRatio>=0.30?30:0)+(r.entropy>=3.5?50:0); r.blocked=r.score>=threshold; }
        return r;
    }
};
#endif
