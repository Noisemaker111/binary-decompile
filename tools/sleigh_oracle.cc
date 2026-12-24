// Parity oracle: Ghidra's own C++ SLEIGH, printing what `binary-decompile pcode` prints.
// stdin lines "hexaddr hexbytes"; argv[1] is x86-64.sla. Built by sleigh-parity.sh.
#include <iostream>
#include <sstream>
#include <map>
#include "loadimage.hh"
#include "sleigh.hh"
using namespace ghidra;
static std::map<uintb,uint1> mem;
class Img : public LoadImage {
public:
  Img() : LoadImage("o") {}
  void loadFill(uint1 *p,int4 n,const Address &a) override { for(int i=0;i<n;++i){auto it=mem.find(a.getOffset()+i); p[i]= it==mem.end()?0:it->second;} }
  string getArchType() const override { return "o"; }
  void adjustVma(long) override {}
};
static void vn(std::ostream &s,const VarnodeData &v){ s << '(' << v.space->getName() << ",0x" << std::hex << v.offset << ',' << std::dec << v.size << ')'; }
class P : public PcodeEmit {
public:
  void dump(const Address &,OpCode opc,VarnodeData *out,VarnodeData *in,int4 n) override {
    std::cout << "  " << std::dec << (int)opc << ' ';
    if (out) vn(std::cout,*out); else std::cout << '-';
    for(int i=0;i<n;++i){ std::cout << ' ';
      if (i==0 && (opc==CPUI_LOAD||opc==CPUI_STORE)) std::cout << "[" << ((AddrSpace*)(uintp)in[0].offset)->getName() << "]";
      else vn(std::cout,in[i]); }
    std::cout << '\n';
  }
};
class A : public AssemblyEmit {
public: void dump(const Address &a,const string &m,const string &b) override { std::cout << std::hex << a.getOffset() << std::dec << ": " << m << ' ' << b; }
};
int main(int argc,char **argv){
  AttributeId::initialize(); ElementId::initialize();
  Img img; ContextInternal ctx; Sleigh sl(&img,&ctx);
  DocumentStorage store;
  std::istringstream x("<sleigh>" + string(argv[1]) + "</sleigh>");
  Element *root = store.parseDocument(x)->getRoot(); store.registerTag(root);
  sl.initialize(store);
  ctx.setVariableDefault("addrsize",2); ctx.setVariableDefault("opsize",1); ctx.setVariableDefault("rexprefix",0); ctx.setVariableDefault("longMode",1);
  std::string line;
  while(std::getline(std::cin,line)){
    std::istringstream ls(line); std::string as,hx; ls>>as>>hx; uintb addr=std::stoull(as,0,16);
    for(size_t i=0;i+1<hx.size();i+=2) mem[addr+i/2]=std::stoi(hx.substr(i,2),0,16);
    Address a(sl.getDefaultCodeSpace(),addr); A ae; P pe;
    try { int len=sl.printAssembly(ae,a); std::cout << " ;len=" << len << '\n'; sl.oneInstruction(pe,a); }
    catch(UnimplError &e){ std::cout << "  UNIMPL\n"; }
    catch(BadDataError &e){ std::cout << std::hex << addr << std::dec << ": BAD\n"; }
  }
}
