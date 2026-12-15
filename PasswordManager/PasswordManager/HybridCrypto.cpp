// HEimdall hybrid record storage. PasswordCrypto.cpp/.h remain unchanged.
#include "framework.h"
#include "HybridCrypto.h"
#include "PasswordCrypto.h" // legacy migration and shared registry path only
#include <bcrypt.h>
#include <ktmw32.h>
#include <shlobj.h>
#include <array>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "KtmW32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "advapi32.lib")

// The deterministic key-generation procedure is version-dependent.
#if SEAL_VERSION_MAJOR != 4 || SEAL_VERSION_MINOR != 7 || SEAL_VERSION_PATCH != 2
#error HEimdall HYB1 requires Microsoft SEAL v4.7.2. Migrate explicitly before changing SEAL versions.
#endif

namespace {

    namespace fs = std::filesystem;

    using Bytes = std::vector<BYTE>;

    using Key = std::array<BYTE, 32>;

    using Salt = std::array<BYTE, 16>;

    static_assert(sizeof(unsigned int)==4, "HYB1 requires 32-bit Record ID");

    constexpr DWORD Iterations = 600000;

    constexpr size_t HeaderBytes = 24, MacBytes = 32, MaxFile = 16 * 1024 * 1024;

    constexpr size_t MaxText = 1024, MaxPassword = 32767;

    constexpr double Scale = 1099511627776.0;
    // 2^40
    constexpr wchar_t PointerName[] = L"HybridGeneration";

    constexpr wchar_t NextIdName[] = L"HybridNextRecordID";

    constexpr wchar_t LegacyPath[] = L"Software\\enc_pass_B\\PasswordManager\\EncryptedEntries";

    std::wstring lastError;

    fs::path root;

    HANDLE lockHandle = INVALID_HANDLE_VALUE;

    std::wstring generation;

    bool encrypted = false;

    struct Failure : std::exception {
        std::wstring message;
        explicit Failure(const wchar_t* s): message(s) {
        }
    };

    void require(bool ok, const wchar_t* msg) {
        if (!ok) throw Failure(msg);
    }
    void bc(NTSTATUS st) {
        require(BCRYPT_SUCCESS(st), L"Windows CNG 암호 연산 실패");
    }
    struct Handle {
        HANDLE h;
        explicit Handle(HANDLE v):h(v) {
        }
        ~Handle(){
            if(h && h!=INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        Handle(const Handle&)=delete;
    };

    struct Reg {
        HKEY h=nullptr;
        ~Reg(){
            if(h) RegCloseKey(h);
        }
    };

    struct Alg {
        BCRYPT_ALG_HANDLE h=nullptr;
        ~Alg(){
            if(h) BCryptCloseAlgorithmProvider(h,0);
        }
    };

    struct Aes {
        BCRYPT_KEY_HANDLE h=nullptr;
        ~Aes(){
            if(h) BCryptDestroyKey(h);
        }
    };

    struct Hash {
        BCRYPT_HASH_HANDLE h=nullptr;
        ~Hash(){
            if(h) BCryptDestroyHash(h);
        }
    };

    struct Secret {
        Key b{
        };
        Secret()=default;
        Secret(const Secret&)=delete;
        Secret& operator=(const Secret&)=delete;
        ~Secret(){
            SecureZeroMemory(b.data(),b.size());
        }
    };

    struct SensitiveBytes {
        Bytes b;
        ~SensitiveBytes(){
            if(!b.empty()) SecureZeroMemory(b.data(),b.size());
        }
    };

    struct SensitiveEntry {
        HybridEntry e;
        ~SensitiveEntry(){
            WipeText(e.password);
            WipeText(e.username);
            WipeText(e.name);
        }
    };

    struct LegacyEntries {
        std::vector<PasswordEntry> v;
        ~LegacyEntries(){
            for(auto& e:v) WipeText(e.password);
        }
    };

    void wipeEntries(std::vector<HybridEntry>& v){
        for(auto& e:v){
            WipeText(e.password);
            WipeText(e.username);
            WipeText(e.name);
        }
        v.clear();
    }
    struct EntryList {
        std::vector<HybridEntry> v;
        ~EntryList(){
            wipeEntries(v);
        }
    };

    template<class F> bool guarded(F&& f) {
        lastError.clear();
        try {
            f();
            return true;
        }
        catch(const Failure& e){
            lastError=e.message;
        }
        catch(const std::exception&){
            lastError=L"파일 또는 Microsoft SEAL 처리 실패 (형식/버전/권한 확인)";
        }
        catch(...){
            lastError=L"알 수 없는 저장소 오류";
        }
        return false;
    }
    void randomBytes(BYTE* p,size_t n){
        bc(BCryptGenRandom(nullptr,p,static_cast<ULONG>(n),BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    }
    std::wstring token(){
        std::array<BYTE,16> r{
        };
        randomBytes(r.data(),r.size());
        std::wstring s;
        for(auto b:r){
            s+=L"0123456789abcdef"[b>>4];
            s+=L"0123456789abcdef"[b&15];
        }
        return s;
    }
    bool validToken(const std::wstring& s){
        return s.size()==32 && std::all_of(s.begin(),s.end(),[](wchar_t c){
            return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');
        });
    }
    void safeDir(const fs::path& p){
        DWORD a=GetFileAttributesW(p.c_str());
        require(a!=INVALID_FILE_ATTRIBUTES && (a&FILE_ATTRIBUTE_DIRECTORY) && !(a&FILE_ATTRIBUTE_REPARSE_POINT),L"저장 폴더가 없거나 reparse point입니다");
    }
    void makeDir(const fs::path& p){
        if(!CreateDirectoryW(p.c_str(),nullptr)) require(GetLastError()==ERROR_ALREADY_EXISTS,L"저장 폴더 생성 실패");
        safeDir(p);
    }
    fs::path dir(const std::wstring& g){
        require(validToken(g),L"잘못된 저장소 세대 ID");
        safeDir(root);
        auto p=root/g;
        safeDir(p);
        return p;
    }
    fs::path recordPath(const std::wstring& g,const std::wstring& t){
        require(validToken(t),L"잘못된 파일 ID");
        return dir(g)/(t+L".bin");
    }
    void put32(Bytes& b,uint32_t v){
        for(int i=0;i<4;++i)b.push_back(static_cast<BYTE>(v>>(8*i)));
    }
    uint32_t get32(const Bytes& b,size_t pos){
        require(pos<=b.size()&&b.size()-pos>=4,L"잘린 헤더");
        uint32_t v=0;
        for(int i=0;i<4;++i)v|=uint32_t(b[pos+i])<<(8*i);
        return v;
    }
    void append(Bytes& b,const Bytes& x){
        b.insert(b.end(),x.begin(),x.end());
    }
    Bytes textBytes(const std::wstring& s){
        static_assert(sizeof(wchar_t)==2,"Windows UTF-16 required");
        Bytes b(s.size()*2);
        if(!b.empty())std::memcpy(b.data(),s.data(),b.size());
        return b;
    }
    std::wstring readText(const Bytes& b,size_t max){
        require(b.size()%2==0 && b.size()/2<=max,L"잘못된 UTF-16 길이");
        std::wstring s(b.size()/2,L'\0');
        if(!b.empty())std::memcpy(s.data(),b.data(),b.size());
        require(s.find(L'\0')==std::wstring::npos,L"잘못된 UTF-16 문자열");
        return s;
    }
    bool equalMac(const BYTE* a,const BYTE* b,size_t n){
        volatile unsigned int diff=0;
        for(size_t i=0;i<n;++i)diff|=a[i]^b[i];
        return diff==0;
    }
    void hmac(const Key& k,const BYTE* data,size_t len,Key& out){
        require(len<=MaxFile+4096,L"HMAC 입력 초과");
        Alg a;
        Hash h;
        bc(BCryptOpenAlgorithmProvider(&a.h,BCRYPT_SHA256_ALGORITHM,nullptr,BCRYPT_ALG_HANDLE_HMAC_FLAG));
        bc(BCryptCreateHash(a.h,&h.h,nullptr,0,const_cast<BYTE*>(k.data()),32,0));
        if(len)bc(BCryptHashData(h.h,const_cast<BYTE*>(data),static_cast<ULONG>(len),0));
        bc(BCryptFinishHash(h.h,out.data(),32,0));
    }
    void derive(const std::wstring& master,const Salt& salt,DWORD it,Secret& out){
        require(!master.empty()&&master.size()<=MaxPassword&&it>=100000&&it<=10000000,L"KDF 설정 또는 마스터 암호 오류");
        Alg a;
        bc(BCryptOpenAlgorithmProvider(&a.h,BCRYPT_SHA256_ALGORITHM,nullptr,BCRYPT_ALG_HANDLE_HMAC_FLAG));
        bc(BCryptDeriveKeyPBKDF2(a.h,reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(master.data())),static_cast<ULONG>(master.size()*2),const_cast<BYTE*>(salt.data()),16,it,out.b.data(),32,0));
    }
    // RFC 5869 HKDF-SHA256, zero salt, explicit domain separation; root is PBKDF2 output.
    void expand(const Key& prk,const char* label,Key& a,const Key* previous=nullptr,BYTE counter=1){
        SensitiveBytes m;
        m.b.reserve((previous ? previous->size() : 0) + std::strlen(label) + 1);
        if(previous)m.b.insert(m.b.end(),previous->begin(),previous->end());
        m.b.insert(m.b.end(),label,label+std::strlen(label));
        m.b.push_back(counter);
        hmac(prk,m.b.data(),m.b.size(),a);
    }
    Bytes gcm(bool enc,const Key& key,const Bytes& input,const Bytes& aad,const BYTE* nonce,BYTE* tag,bool* rejected=nullptr){

        require(!input.empty()&&input.size()<=MaxFile&&aad.size()<=MaxFile,L"AES 입력 크기 오류");
        Alg a;
        Aes k;

        bc(BCryptOpenAlgorithmProvider(&a.h,BCRYPT_AES_ALGORITHM,nullptr,0));

        bc(BCryptSetProperty(a.h,BCRYPT_CHAINING_MODE,reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),sizeof(BCRYPT_CHAIN_MODE_GCM),0));

        bc(BCryptGenerateSymmetricKey(a.h,&k.h,nullptr,0,const_cast<BYTE*>(key.data()),32,0));

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);

        info.pbNonce=const_cast<BYTE*>(nonce);
        info.cbNonce=12;
        info.pbTag=tag;
        info.cbTag=16;
        info.pbAuthData=const_cast<BYTE*>(aad.data());
        info.cbAuthData=static_cast<ULONG>(aad.size());

        SensitiveBytes out;
        out.b.resize(input.size());
        ULONG written=0;

        NTSTATUS st=enc?BCryptEncrypt(k.h,const_cast<BYTE*>(input.data()),static_cast<ULONG>(input.size()),&info,nullptr,0,out.b.data(),static_cast<ULONG>(out.b.size()),&written,0):BCryptDecrypt(k.h,const_cast<BYTE*>(input.data()),static_cast<ULONG>(input.size()),&info,nullptr,0,out.b.data(),static_cast<ULONG>(out.b.size()),&written,0);

        if(!BCRYPT_SUCCESS(st)&&rejected&&static_cast<unsigned long>(st)==0xC000A002UL)*rejected=true;

        bc(st);
        require(written==input.size(),L"AES 출력 길이 오류");
        return std::move(out.b);

    }
    Bytes aesEncrypt(const Key& k,const Bytes& plain,const Bytes& aad){
        std::array<BYTE,12> n{
        };
        std::array<BYTE,16> tag{
        };
        randomBytes(n.data(),n.size());
        auto c=gcm(true,k,plain,aad,n.data(),tag.data());
        Bytes r(n.begin(),n.end());
        r.insert(r.end(),tag.begin(),tag.end());
        append(r,c);
        return r;
    }
    Bytes aesDecrypt(const Key& k,const Bytes& r,const Bytes& aad,bool* rejected=nullptr){
        require(r.size()>28,L"잘못된 AES 레코드");
        std::array<BYTE,16>tag{
        };
        std::copy_n(r.begin()+12,16,tag.begin());
        Bytes c(r.begin()+28,r.end());
        return gcm(false,k,c,aad,r.data(),tag.data(),rejected);
    }
    Bytes masterCheck(const Key& rootKey){
        auto r=aesEncrypt(rootKey,textBytes(L"PM-VAULT-V1"),textBytes(L"MasterCheck"));
        Bytes b={
            'P','M','0','1'
        };
        append(b,r);
        return b;
    }
    Bytes regBinary(const wchar_t* n,size_t max){
        DWORD size=0;
        require(RegGetValueW(HKEY_CURRENT_USER,REGISTRY_PATH,n,RRF_RT_REG_BINARY,nullptr,nullptr,&size)==ERROR_SUCCESS&&size>0&&size<=max,L"레지스트리 바이너리 설정 읽기 실패");
        Bytes b(size);
        require(RegGetValueW(HKEY_CURRENT_USER,REGISTRY_PATH,n,RRF_RT_REG_BINARY,nullptr,b.data(),&size)==ERROR_SUCCESS&&size==b.size(),L"레지스트리 설정 읽기 실패");
        return b;
    }
    DWORD regDword(const wchar_t* n){
        DWORD v=0,size=sizeof(v);
        require(RegGetValueW(HKEY_CURRENT_USER,REGISTRY_PATH,n,RRF_RT_REG_DWORD,nullptr,&v,&size)==ERROR_SUCCESS&&size==sizeof(v),L"KDF 설정 읽기 실패");
        return v;
    }
    void loadKdf(Salt& salt,DWORD& it){
        auto b=regBinary(L"KdfSalt",16);
        require(b.size()==16&&regDword(L"KdfVersion")==1,L"지원하지 않는 KDF 설정");
        std::copy(b.begin(),b.end(),salt.begin());
        it=regDword(L"KdfIterations");
    }
    void authenticate(const std::wstring& master,Secret& r,bool* rejected){
        if(rejected)*rejected=false;
        Salt s{
        };
        DWORD it;
        loadKdf(s,it);
        derive(master,s,it,r);
        auto b=regBinary(L"MasterCheck",4096);
        require(b.size()>32&&std::memcmp(b.data(),"PM01",4)==0,L"MasterCheck 형식 오류");
        SensitiveBytes p;
        p.b=aesDecrypt(r.b,Bytes(b.begin()+4,b.end()),textBytes(L"MasterCheck"),rejected);
        require(p.b==textBytes(L"PM-VAULT-V1"),L"MasterCheck 불일치");
    }
    std::wstring readGeneration(){
        wchar_t b[33]{
        };
        DWORD size=sizeof(b);
        LONG rc=RegGetValueW(HKEY_CURRENT_USER,REGISTRY_PATH,PointerName,RRF_RT_REG_SZ,nullptr,b,&size);
        if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return {
        };
        require(rc==ERROR_SUCCESS&&size==sizeof(b)&&b[32]==0&&validToken(b),L"HybridGeneration 손상");
        return b;
    }
    void setValue(HKEY h,const wchar_t* n,DWORD type,const BYTE* p,DWORD len){
        require(RegSetValueExW(h,n,0,type,p,len)==ERROR_SUCCESS,L"레지스트리 저장 실패");
    }
    void setDword(HKEY h,const wchar_t* n,DWORD v){
        setValue(h,n,REG_DWORD,reinterpret_cast<const BYTE*>(&v),sizeof(v));
    }
    void delValue(HKEY h,const wchar_t* n){
        auto r=RegDeleteValueW(h,n);
        require(r==ERROR_SUCCESS||r==ERROR_FILE_NOT_FOUND,L"레지스트리 삭제 실패");
    }
    // File generations are staged before the registry commit. No active file is overwritten.
    void commit(const std::wstring& g,bool enabled,unsigned int nextId,const Salt* salt=nullptr,DWORD it=0,const Key* rootKey=nullptr){

        Handle tx(CreateTransaction(nullptr,nullptr,0,0,0,0,nullptr));
        require(tx.h!=INVALID_HANDLE_VALUE,L"레지스트리 트랜잭션 생성 실패");

        {
            Reg r;
            require(RegCreateKeyTransactedW(HKEY_CURRENT_USER,REGISTRY_PATH,0,nullptr,REG_OPTION_NON_VOLATILE,KEY_SET_VALUE,nullptr,&r.h,nullptr,tx.h,nullptr)==ERROR_SUCCESS,L"레지스트리 트랜잭션 열기 실패");

            setValue(r.h,PointerName,REG_SZ,reinterpret_cast<const BYTE*>(g.c_str()),static_cast<DWORD>((g.size()+1)*2));
            setDword(r.h,L"MasterPasswordEnabled",enabled?1:0);
            setDword(r.h,NextIdName,nextId);

            if(salt&&rootKey){
                setValue(r.h,L"KdfSalt",REG_BINARY,salt->data(),16);
                setDword(r.h,L"KdfIterations",it);
                setDword(r.h,L"KdfVersion",1);
                auto b=masterCheck(*rootKey);
                setValue(r.h,L"MasterCheck",REG_BINARY,b.data(),static_cast<DWORD>(b.size()));
            }
            else if(!enabled){
                for(auto n:{
                    L"KdfSalt",L"KdfIterations",L"KdfVersion",L"MasterCheck"
                })delValue(r.h,n);
            }
        }
        require(CommitTransaction(tx.h)!=FALSE,L"레지스트리 변경 확정 실패");

    }

    // All secret-bearing objects are owned by one operation, never by the UI session.
    struct ClearSecretKey {
        void operator()(seal::SecretKey* key) const noexcept {
            if (!key) return;
            auto& p = key->data();
            if (p.coeff_count()) SecureZeroMemory(p.data(), p.coeff_count() * sizeof(uint64_t));
            delete key;
        }
    };

    // Public parameters only. No password, seed, or key is stored in this context.
    seal::EncryptionParameters ckksParameters(){
        seal::EncryptionParameters p(seal::scheme_type::ckks);
        p.set_poly_modulus_degree(8192);
        p.set_coeff_modulus(seal::CoeffModulus::Create(8192,{60,40,40,60}));
        return p;
    }

    std::unique_ptr<seal::SEALContext> publicContext(){
        auto p=ckksParameters();
        p.set_random_generator(std::make_shared<seal::Blake2xbPRNGFactory>());
        auto ctx=std::make_unique<seal::SEALContext>(p,true,seal::sec_level_type::tc128);
        require(ctx->parameters_set(),L"CKKS 파라미터 오류");
        return ctx;
    }

    struct OperationKeys {

        Secret aes, mac;

        std::unique_ptr<seal::SEALContext> context;

        std::unique_ptr<seal::SecretKey, ClearSecretKey> sk;

        std::unique_ptr<seal::CKKSEncoder> encoder;

        std::unique_ptr<seal::Encryptor> enc;

        std::unique_ptr<seal::Decryptor> dec;

        // Member destruction is reverse order: decryptor, encryptor, encoder,
        // secret key (explicit wipe), context, MAC/AES arrays (explicit wipe).
        // This also applies if construction throws partway through.
        OperationKeys(const OperationKeys&)=delete;
        OperationKeys& operator=(const OperationKeys&)=delete;
        ~OperationKeys()=default;
        explicit OperationKeys(const Key& r){

            Secret zero,prk,s1,s2;
            hmac(zero.b,r.data(),r.size(),prk.b);

            expand(prk.b,"HEimdall/v1/AES",aes.b);
            expand(prk.b,"HEimdall/v1/MAC",mac.b);

            expand(prk.b,"HEimdall/v1/CKKS-SK",s1.b);
            expand(prk.b,"HEimdall/v1/CKKS-SK",s2.b,&s1.b,2);

            seal::prng_seed_type seed{
            };

            // Explicit little-endian words, independent of host layout.
            for(size_t i=0;i<8;++i)for(size_t j=0;j<8;++j)seed[i]|=uint64_t((i<4?s1.b:s2.b)[(i%4)*8+j])<<(8*j);

            struct ClearSeed{
                seal::prng_seed_type& s;
                ~ClearSeed(){
                    SecureZeroMemory(s.data(),sizeof(s));
                }
            }
            clear{
                seed
            };

            auto p=ckksParameters();

            // Deterministic context ONLY for secret key sampling. NEVER encrypt with it.
            {
                auto kp=p;
                kp.set_random_generator(std::make_shared<seal::Blake2xbPRNGFactory>(seed));
                seal::SEALContext kc(kp,true,seal::sec_level_type::tc128);
                require(kc.parameters_set(),L"CKKS 키 파라미터 오류");
                seal::KeyGenerator kg(kc);
                sk.reset(new seal::SecretKey(kg.secret_key()));
            }
            context=publicContext();

            encoder=std::make_unique<seal::CKKSEncoder>(*context);
            enc=std::make_unique<seal::Encryptor>(*context,*sk);
            dec=std::make_unique<seal::Decryptor>(*context,*sk);

        }
    };

    // Fixed vector layout: slot 0 = UTF-16 code unit count, slots 1..1024 = code units.
    struct WipePlain {
        seal::Plaintext& p;
        ~WipePlain(){
            if(p.coeff_count()) SecureZeroMemory(p.data(),p.coeff_count()*sizeof(uint64_t));
        }
    };

    Bytes sealEncrypt(OperationKeys& s,const std::vector<double>& v){
        seal::Plaintext p(seal::MemoryPoolHandle::New(true));
        WipePlain wipe{
            p
        };
        s.encoder->encode(v,Scale,p,seal::MemoryPoolHandle::New(true));
        seal::Ciphertext c;
        s.enc->encrypt_symmetric(p,c,seal::MemoryPoolHandle::New(true));
        std::ostringstream os(std::ios::binary|std::ios::out);
        c.save(os,seal::compr_mode_type::none);
        auto a=os.str();
        return Bytes(a.begin(),a.end());
    }
    struct WipeDoubles {
        std::vector<double>& v;
        ~WipeDoubles(){
            if(!v.empty()) SecureZeroMemory(v.data(),v.size()*sizeof(double));
        }
    };

    Bytes sealText(OperationKeys& s,const std::wstring& t){
        require(t.size()<=MaxText&&t.find(L'\0')==std::wstring::npos,L"서비스명/계정은 1024 UTF-16 코드 단위 이하");
        std::vector<double> v(MaxText+1);
        WipeDoubles wipe{
            v
        };
        v[0]=static_cast<double>(t.size());
        for(size_t i=0;i<t.size();++i)v[i+1]=static_cast<uint16_t>(t[i]);
        return sealEncrypt(s,v);
    }
    void sealLoad(OperationKeys& s,const Bytes& b,seal::Ciphertext& c){
        require(!b.empty()&&b.size()<=MaxFile,L"CKKS 길이 오류");
        std::istringstream is(std::string(b.begin(),b.end()),std::ios::binary|std::ios::in);
        auto count=c.load(*s.context,is);
        require(count==static_cast<std::streamoff>(b.size())&&c.parms_id()==s.context->first_parms_id()&&c.size()==2&&c.scale()==Scale,L"CKKS 형식/레벨/scale 오류");
    }
    std::vector<double> sealDecode(OperationKeys& s,const Bytes& b){
        seal::Ciphertext c;
        sealLoad(s,b,c);
        seal::Plaintext p(seal::MemoryPoolHandle::New(true));
        WipePlain wipe{
            p
        };
        s.dec->decrypt(c,p);
        std::vector<double> v;
        try{
            s.encoder->decode(p,v,seal::MemoryPoolHandle::New(true));
        }
        catch(...){
            if(!v.empty())SecureZeroMemory(v.data(),v.size()*sizeof(double));
            throw;
        }
        return v;
    }
    uint64_t exactish(double d,uint64_t max){
        require(std::isfinite(d)&&d>=-0.125&&d<=static_cast<double>(max)+0.125,L"CKKS 복원 범위 오류");
        auto r=std::round(d);
        require(std::abs(d-r)<=0.125,L"CKKS 복원 오차 초과");
        return static_cast<uint64_t>(r);
    }
    std::wstring unsealText(OperationKeys& s,const Bytes& b){
        auto v=sealDecode(s,b);
        WipeDoubles wipe{
            v
        };
        require(v.size()>MaxText,L"CKKS 슬롯 수 오류");
        size_t n=static_cast<size_t>(exactish(v[0],MaxText));
        std::wstring t;
        for(size_t i=1;i<=MaxText;++i){
            auto c=exactish(v[i],65535);
            if(i<=n){
                require(c!=0,L"잘못된 문자");
                t+=static_cast<wchar_t>(c);
            }
            else require(c==0,L"CKKS padding 오류");
        }
        return t;
    }
    // Split RecordID into two 16-bit slots to avoid large-magnitude rounding problems.
    Bytes sealId(OperationKeys& s,unsigned int id){
        return sealEncrypt(s,{
            double(id&65535),double(id>>16)
        });
    }
    unsigned int unsealId(OperationKeys& s,const Bytes& b){
        auto v=sealDecode(s,b);
        WipeDoubles wipe{
            v
        };
        require(v.size()>=2,L"Record ID 슬롯 오류");
        auto id=static_cast<unsigned int>(exactish(v[0],65535)|(exactish(v[1],65535)<<16));
        require(id!=0,L"잘못된 Record ID");
        return id;
    }

    Bytes readFile(const fs::path& p){
        Handle f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        require(f.h!=INVALID_HANDLE_VALUE,L"레코드 열기 실패");
        BY_HANDLE_FILE_INFORMATION info{
        };
        require(GetFileInformationByHandle(f.h,&info)&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)),L"잘못된 레코드 파일");
        LARGE_INTEGER n{
        };
        require(GetFileSizeEx(f.h,&n)&&n.QuadPart>=static_cast<LONGLONG>(HeaderBytes)&&n.QuadPart<=static_cast<LONGLONG>(MaxFile),L"레코드 파일 크기 오류");
        Bytes b(static_cast<size_t>(n.QuadPart));
        DWORD got=0;
        require(ReadFile(f.h,b.data(),static_cast<DWORD>(b.size()),&got,nullptr)&&got==b.size(),L"레코드 읽기 실패");
        return b;
    }
    void writeFile(const fs::path& p,const Bytes& b){
        require(b.size()<=MaxFile,L"레코드 크기 초과");
        auto tmp=p;
        tmp+=L"."+token()+L".tmp";
        bool ok=false;

        {
            Handle f(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
            if(f.h!=INVALID_HANDLE_VALUE){
                DWORD written=0;
                ok=WriteFile(f.h,b.data(),static_cast<DWORD>(b.size()),&written,nullptr)&&written==b.size()&&FlushFileBuffers(f.h);
            }
        }
        if(ok)ok=MoveFileExW(tmp.c_str(),p.c_str(),MOVEFILE_WRITE_THROUGH)!=FALSE;
        // no replace
        if(!ok)DeleteFileW(tmp.c_str());
        require(ok,L"레코드 저장 실패 (기존 파일은 덮어쓰지 않음)");
    }
    std::vector<std::wstring> listTokens(const std::wstring& g){
        std::vector<std::wstring> out;
        for(const auto& e:fs::directory_iterator(dir(g))){
            auto p=e.path();
            if(p.extension()!=L".bin")continue;
            auto t=p.stem().wstring();
            require(validToken(t),L"알 수 없는 .bin 파일");
            out.push_back(t);
        }
        return out;
    }
    // MAC includes the external opaque generation/file identifiers, so moving a record fails authentication.
    Key recordMac(OperationKeys& s,const std::wstring& g,const std::wstring& t,const Bytes& b,size_t n){
        Bytes input;
        input.reserve(128+n);
        append(input,textBytes(g));
        append(input,textBytes(t));
        input.insert(input.end(),b.begin(),b.begin()+n);
        Key result{
        };
        hmac(s.mac.b,input.data(),input.size(),result);
        return result;
    }
    using Fields=std::array<Bytes,4>;

    Bytes header(const Fields& f){
        Bytes b={
            'H','Y','B','1'
        };
        put32(b,1);
        for(const auto& x:f){
            require(x.size()<=MaxFile,L"필드 길이 초과");
            put32(b,static_cast<uint32_t>(x.size()));
        }
        return b;
    }
    Fields parse(const Bytes& b){
        require(b.size()>=HeaderBytes+MacBytes&&b.size()<=MaxFile&&std::memcmp(b.data(),"HYB1",4)==0&&get32(b,4)==1,L"레코드 헤더/버전 오류");
        size_t end=b.size()-MacBytes,pos=HeaderBytes;
        Fields f;
        for(size_t i=0;i<4;++i){
            size_t n=get32(b,8+i*4);
            require(n>0&&n<=end-pos,L"레코드 필드 범위 오류");
            f[i]=Bytes(b.begin()+pos,b.begin()+pos+n);
            pos+=n;
        }
        require(pos==end,L"레코드 끝 위치 오류");
        return f;
    }
    Bytes aadFor(const Fields& f){
        Bytes a=header(f);
        for(size_t i=0;i<3;++i)append(a,f[i]);
        return a;
    }
    Fields authenticatedFields(OperationKeys& s,const std::wstring& g,const std::wstring& t){
        auto b=readFile(recordPath(g,t));
        require(b.size()>=HeaderBytes+MacBytes,L"레코드 잘림");
        auto mac=recordMac(s,g,t,b,b.size()-MacBytes);
        require(equalMac(mac.data(),b.data()+b.size()-MacBytes,MacBytes),L"레코드 HMAC 검증 실패: 변조 또는 손상");
        return parse(b);
    }
    void validateEntry(const HybridEntry& e){
        require(e.id&& !e.name.empty() &&e.name.size()<=MaxText&&e.username.size()<=MaxText&&!e.password.empty()&&e.password.size()<=MaxPassword&&e.name.find(L'\0')==std::wstring::npos&&e.username.find(L'\0')==std::wstring::npos&&e.password.find(L'\0')==std::wstring::npos,L"인증 정보 길이 또는 형식 오류");
    }
    void saveEncrypted(OperationKeys& s,const std::wstring& g,const HybridEntry& e,const std::wstring& t){
        validateEntry(e);
        Fields f;
        f[0]=sealId(s,e.id);
        f[1]=sealText(s,e.name);
        f[2]=sealText(s,e.username);
        SensitiveBytes pw;
        pw.b=textBytes(e.password);
        f[3].resize(28+pw.b.size());
        auto aad=aadFor(f);
        f[3]=aesEncrypt(s.aes.b,pw.b,aad);

        // Validate CKKS rounding and AES-GCM before publishing a record.
        SensitiveEntry check;
        check.e.id=unsealId(s,f[0]);
        check.e.name=unsealText(s,f[1]);
        check.e.username=unsealText(s,f[2]);

        SensitiveBytes recovered;
        recovered.b=aesDecrypt(s.aes.b,f[3],aad);

        require(check.e.id==e.id&&check.e.name==e.name&&check.e.username==e.username&&recovered.b==pw.b,L"레코드 암호화 재검증 실패");

        Bytes b=header(f);
        for(auto& x:f)append(b,x);
        auto mac=recordMac(s,g,t,b,b.size());
        b.insert(b.end(),mac.begin(),mac.end());
        writeFile(recordPath(g,t),b);
    }
    HybridEntry readEncrypted(OperationKeys& s,const std::wstring& g,const std::wstring& t,bool full){
        auto f=authenticatedFields(s,g,t);
        SensitiveEntry out;
        out.e.id=unsealId(s,f[0]);
        out.e.name=unsealText(s,f[1]);
        require(!out.e.name.empty(),L"서비스명 없음");
        out.e.fileToken=t;
        if(full){
            out.e.username=unsealText(s,f[2]);
            SensitiveBytes pw;
            pw.b=aesDecrypt(s.aes.b,f[3],aadFor(f));
            out.e.password=readText(pw.b,MaxPassword);
            validateEntry(out.e);
        }
        return std::move(out.e);
    }
    void sortList(std::vector<HybridEntry>& v,unsigned int& next){
        std::sort(v.begin(),v.end(),[](const HybridEntry& a,const HybridEntry& b){
            return a.id<b.id;
        });
        for(size_t i=1;i<v.size();++i)require(v[i-1].id!=v[i].id,L"중복 Record ID");
        next=v.empty()?1:v.back().id+1;
    }
    void loadList(OperationKeys* s,const std::wstring& g,std::vector<HybridEntry>& v,unsigned int& next){
        require(s!=nullptr,L"HE 세션 없음");
        EntryList temp;
        for(const auto& t:listTokens(g))temp.v.push_back(readEncrypted(*s,g,t,false));
        sortList(temp.v,next);
        wipeEntries(v);
        v=std::move(temp.v);
    }
    bool removeGeneration(const std::wstring& g) noexcept {
        if(g.empty())return true;
        try{
            auto p=dir(g);
            for(const auto& e:fs::directory_iterator(p)){
                auto a=GetFileAttributesW(e.path().c_str());
                if(a==INVALID_FILE_ATTRIBUTES||(a&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return false;
                if(!DeleteFileW(e.path().c_str()))return false;
            }
            return RemoveDirectoryW(p.c_str())!=FALSE;
        }
        catch(...){
            return false;
        }
    }
    struct Stage {
        std::wstring g=token();
        bool committed=false;
        Stage(){
            safeDir(root);
            require(CreateDirectoryW((root/g).c_str(),nullptr)!=FALSE,L"새 저장소 세대 생성 실패");
        }
        ~Stage(){
            if(!committed)removeGeneration(g);
        }
    };

    void activate(Stage& st,bool enc,unsigned int nextId,const Salt* salt=nullptr,DWORD it=0,const Key* k=nullptr){
        auto old=generation;
        commit(st.g,enc,nextId,salt,it,k);
        st.committed=true;
        generation.swap(st.g);
        encrypted=enc;
        if(!removeGeneration(old))lastError=L"이전 저장소 세대 정리 실패: 수동 확인 필요";
    }
    // Old encrypted registry records are only read for migration, never written by this module.
    void cleanLegacyEncrypted(){
        Reg r;
        LONG rc=RegOpenKeyExW(HKEY_CURRENT_USER,REGISTRY_PATH,0,KEY_READ|KEY_WRITE|DELETE,&r.h);
        if(rc==ERROR_FILE_NOT_FOUND)return;
        if(rc!=ERROR_SUCCESS){
            lastError=L"기존 레지스트리 암호문 정리 실패";
            return;
        }
        rc=RegDeleteTreeW(r.h,L"EncryptedEntries");
        if(rc!=ERROR_SUCCESS&&rc!=ERROR_FILE_NOT_FOUND&&rc!=ERROR_PATH_NOT_FOUND)lastError=L"기존 레지스트리 암호문 정리 실패";
    }
    void cleanLegacyPlain(const std::vector<HybridEntry>& v){
        std::vector<PasswordEntry> list;
        for(const auto& e:v)list.push_back({
            e.id,e.name,L""
        });
        if(!list.empty()&&!DeleteLegacyPlaintextEntries(list))lastError=L"기존 레지스트리 평문 항목 정리 실패";
    }
    void cleanAllLegacyPlainAfterReset(){

        Reg r;
        LONG rc=RegOpenKeyExW(HKEY_CURRENT_USER,REGISTRY_PATH,0,KEY_QUERY_VALUE|KEY_SET_VALUE,&r.h);

        if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return;

        if(rc!=ERROR_SUCCESS){
            lastError=L"기존 평문 레지스트리 정리 실패";
            return;
        }
        DWORD maximum=0;

        if(RegQueryInfoKeyW(r.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,&maximum,nullptr,nullptr,nullptr)!=ERROR_SUCCESS){
            lastError=L"기존 평문 레지스트리 열거 실패";
            return;
        }
        std::vector<wchar_t> buf(static_cast<size_t>(maximum)+2);
        DWORD index=0;

        for(;;){
            DWORD n=static_cast<DWORD>(buf.size());
            rc=RegEnumValueW(r.h,index,buf.data(),&n,nullptr,nullptr,nullptr,nullptr);
            if(rc==ERROR_NO_MORE_ITEMS)break;

            if(rc!=ERROR_SUCCESS){
                lastError=L"기존 평문 레지스트리 열거 실패";
                return;
            }
            std::wstring value(buf.data(),n);
            auto pos=value.find(L'_');
            unsigned int id=0;

            if(pos!=std::wstring::npos&&ParseEntryNumber(value.substr(0,pos),id)){

                if(RegDeleteValueW(r.h,value.c_str())==ERROR_SUCCESS)continue;

                lastError=L"기존 평문 레지스트리 정리 실패";

            }
            ++index;

        }
    }
    void checkActive(){
        bool enabled=false;
        require(lockHandle!=INVALID_HANDLE_VALUE&&readGeneration()==generation&&LoadMasterPasswordEnabled(enabled)&&enabled==encrypted,L"저장소 상태가 변경되었거나 초기화되지 않음");
    }
    void verifySame(const HybridEntry& a,const HybridEntry& b){
        require(a.id==b.id&&a.name==b.name&&a.username==b.username&&a.password==b.password,L"신규 레코드 재읽기 검증 실패");
    }
    void stageOne(Stage& st,OperationKeys* s,const HybridEntry& e){
        require(s!=nullptr,L"HE 세션 없음");
        auto t=token();
        saveEncrypted(*s,st.g,e,t);
        SensitiveEntry test;
        test.e=readEncrypted(*s,st.g,t,true);
        verifySame(e,test.e);
    }
    // Zero is the exhausted sentinel. A reservation is durable before creating a file;
    // failed writes can leave gaps, but ordinary deletion never recycles IDs.
    unsigned int readNextId(unsigned int minimum){

        unsigned int n=regDword(NextIdName);

        require(n==0||(minimum!=0&&n>=minimum),L"Record ID 카운터 손상");
        return n;

    }
    void reserveNextId(unsigned int id,unsigned int& next){

        require(id!=0&&regDword(NextIdName)==id,L"Record ID 카운터 불일치");

        Reg r;
        require(RegOpenKeyExW(HKEY_CURRENT_USER,REGISTRY_PATH,0,KEY_SET_VALUE,&r.h)==ERROR_SUCCESS,L"Record ID 카운터 열기 실패");

        unsigned int n=id+1;
        setDword(r.h,NextIdName,n);
        next=n;

        require(RegFlushKey(r.h)==ERROR_SUCCESS,L"Record ID 예약 저장 실패");

    }

} // namespace

bool HybridInitialize(){
    return guarded([&]{
        require(lockHandle==INVALID_HANDLE_VALUE,L"중복 초기화");
        PWSTR p=nullptr;
        require(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&p)),L"LocalAppData 경로 오류");
        std::unique_ptr<wchar_t,decltype(&CoTaskMemFree)> hold(p,&CoTaskMemFree);
        fs::path base(p);
        require(base.root_name()==L"C:"||base.root_name()==L"c:",L"LocalAppData가 C 드라이브가 아닙니다. 저장 위치를 확인하세요");
        safeDir(base);
        auto app=base/L"HEimdall";
        makeDir(app);
        root=app/L"Vault";
        makeDir(root);
        Handle l(CreateFileW((root/L"vault.lock").c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        require(l.h!=INVALID_HANDLE_VALUE,L"다른 HEimdall 인스턴스가 실행 중이거나 저장소 접근 실패");
        BY_HANDLE_FILE_INFORMATION info{
        };
        require(GetFileInformationByHandle(l.h,&info)&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)),L"저장소 잠금 파일 오류");
        generation=readGeneration();
        require(LoadMasterPasswordEnabled(encrypted),L"마스터 암호 상태 오류");
        if(!generation.empty())dir(generation);
        else {
            for(const auto& e:fs::directory_iterator(root))if(validToken(e.path().filename().wstring()))require(false,L"활성 저장소 정보 없이 기존 .bin 세대가 있습니다. 백업/레지스트리를 확인하세요");
        }
        lockHandle=l.h;
        l.h=INVALID_HANDLE_VALUE;
    });
}
void HybridClose() noexcept {
    if(lockHandle!=INVALID_HANDLE_VALUE){
        CloseHandle(lockHandle);
        lockHandle=INVALID_HANDLE_VALUE;
    }
    generation.clear();
}
std::wstring HybridLastError(){
    return lastError;
}
bool HybridHasFileVault(bool& exists){
    return guarded([&]{
        checkActive();
        exists=!generation.empty();
    });
}
bool HybridLoadUnencrypted(std::vector<HybridEntry>& entries,unsigned int& nextId){
    return guarded([&]{
        checkActive();
        require(!encrypted&&!generation.empty(),L"평문 파일 저장소 없음");
        require(listTokens(generation).empty(),L"마스터 암호 없이 기존 .bin 파일이 발견되었습니다. 사용을 중단합니다");
        wipeEntries(entries);
        nextId=1;
    });
}
bool HybridSetup(const std::wstring& master,std::vector<HybridEntry>& entries,unsigned int& nextId){
    return guarded([&]{
        checkActive();
        require(!encrypted&&master.size()>=8,L"마스터 암호 설정 상태 오류");
        if(!generation.empty())require(listTokens(generation).empty(),L"기존 파일이 있어 설정을 중단합니다");
        Reg r;
        LONG old=RegOpenKeyExW(HKEY_CURRENT_USER,LegacyPath,0,KEY_READ,&r.h);
        require(old==ERROR_FILE_NOT_FOUND||old==ERROR_PATH_NOT_FOUND,L"이전 암호문이 존재합니다. 덮어쓰지 않습니다");
        Salt salt{
        };
        randomBytes(salt.data(),salt.size());
        Secret rk;
        derive(master,salt,Iterations,rk);
        OperationKeys s(rk.b);
        Stage st;
        for(const auto& e:entries)stageOne(st,&s,e);
        EntryList list;
        unsigned int next;
        loadList(&s,st.g,list.v,next);
        bool legacy=generation.empty();
        activate(st,true,next,&salt,Iterations,&rk.b);
        if(legacy)cleanLegacyPlain(entries);
        wipeEntries(entries);
        entries=std::move(list.v);
        nextId=next;
    });
}
bool HybridUnlock(const std::wstring& master,std::vector<HybridEntry>& entries,unsigned int& nextId,bool* rejected){
    return guarded([&]{
        checkActive();
        require(encrypted,L"암호화 모드 아님");
        Secret rk;
        authenticate(master,rk,rejected);
        OperationKeys s(rk.b);
        if(generation.empty()){

            LegacyEntries legacy;
            unsigned int oldNext;
            require(UnlockEncryptedStorage(master,legacy.v,oldNext,rejected),L"기존 AES 레지스트리 데이터 읽기 실패");
            Stage st;
            for(const auto& old:legacy.v){
                SensitiveEntry e;
                e.e={
                    old.id,old.name,L"",old.password,L""
                };
                stageOne(st,&s,e.e);
            }
            EntryList list;
            unsigned int next;
            loadList(&s,st.g,list.v,next);
            activate(st,true,next);
            cleanLegacyEncrypted();
            cleanLegacyPlain(list.v);
            wipeEntries(entries);
            entries=std::move(list.v);
            nextId=next;

        }
        else{
            EntryList list;
            unsigned int minimum;
            loadList(&s,generation,list.v,minimum);
            auto next=readNextId(minimum);
            wipeEntries(entries);
            entries=std::move(list.v);
            nextId=next;
        }
    });
}
bool HybridAdd(const std::wstring& master,HybridEntry& entry,unsigned int& nextId,bool* rejected){
    return guarded([&]{
        checkActive();
        require(encrypted&&!generation.empty(),L"암호화 저장소 없음");
        Secret rk;
        authenticate(master,rk,rejected);
        OperationKeys s(rk.b);
        validateEntry(entry);
        require(!entry.username.empty(),L"ID 또는 Email을 입력하세요");
        require(entry.id==nextId,L"Record ID 불일치");
        reserveNextId(entry.id,nextId);
        auto t=token();
        saveEncrypted(s,generation,entry,t);
        try{
            SensitiveEntry test;
            test.e=readEncrypted(s,generation,t,true);
            verifySame(entry,test.e);
        }
        catch(...){
            require(DeleteFileW(recordPath(generation,t).c_str())!=FALSE,L"저장 검증 실패 및 새 파일 정리 실패. 재시작 후 저장소를 확인하세요");
            throw;
        }
        entry.fileToken=std::move(t);
        WipeText(entry.password);
        WipeText(entry.username);
    });
}
bool HybridLoadSelected(const std::wstring& master,const HybridEntry& entry,HybridEntry& result,bool* rejected){
    return guarded([&]{
        checkActive();
        require(!generation.empty()&&encrypted,L"암호화 저장소 없음");
        Secret rk;
        authenticate(master,rk,rejected);
        OperationKeys s(rk.b);
        SensitiveEntry e;
        e.e=readEncrypted(s,generation,entry.fileToken,true);
        require(e.e.id==entry.id&&e.e.name==entry.name,L"선택 레코드 불일치");
        WipeText(result.password);
        WipeText(result.username);
        result=std::move(e.e);
    });
}
bool HybridDelete(const std::wstring& master,const HybridEntry& entry,bool* rejected){
    return guarded([&]{
        checkActive();
        require(!generation.empty()&&encrypted,L"암호화 저장소 없음");
        Secret rk;
        authenticate(master,rk,rejected);
        OperationKeys s(rk.b);
        SensitiveEntry e;
        e.e=readEncrypted(s,generation,entry.fileToken,false);
        require(e.e.id==entry.id&&e.e.name==entry.name,L"삭제 레코드 불일치");
        require(DeleteFileW(recordPath(generation,entry.fileToken).c_str())!=FALSE,L"레코드 삭제 실패");
    });
}
bool HybridChangeMaster(const std::wstring& oldMaster,const std::wstring& newMaster,std::vector<HybridEntry>& entries,unsigned int& nextId){
    return guarded([&]{
        checkActive();
        require(encrypted&&!generation.empty()&&newMaster.size()>=8,L"마스터 암호 변경 상태 오류");
        Secret oldKey,newKey;
        authenticate(oldMaster,oldKey,nullptr);
        OperationKeys oldKeys(oldKey.b);
        Salt salt{
        };
        randomBytes(salt.data(),salt.size());
        derive(newMaster,salt,Iterations,newKey);
        OperationKeys s(newKey.b);
        Stage st;
        for(const auto& t:listTokens(generation)){
            SensitiveEntry e;
            e.e=readEncrypted(oldKeys,generation,t,true);
            stageOne(st,&s,e.e);
        }
        EntryList list;
        unsigned int next;
        loadList(&s,st.g,list.v,next);
        next=readNextId(next);
        activate(st,true,next,&salt,Iterations,&newKey.b);
        wipeEntries(entries);
        entries=std::move(list.v);
        nextId=next;
    });
}
// The original master-removal button is already hidden. Fail closed even if invoked.
bool HybridRemoveMaster(const std::wstring&,std::vector<HybridEntry>&,unsigned int&,bool& cleanupOk,bool& rejected){
    cleanupOk=true;
    rejected=false;
    return guarded([&]{
        require(false,L"마스터 암호 삭제는 지원하지 않습니다. 암호화 저장소를 평문으로 전환하지 않습니다");
    });
}
bool HybridReset(){
    return guarded([&]{
        checkActive();
        require(encrypted,L"초기화 상태 오류");
        // explicit destructive reset; leave a valid empty generation
        if(generation.empty()){
            require(ResetPasswordManagerStorage(),L"기존 레지스트리 초기화 실패");
            encrypted=false;
            return;
        }
        Stage st;
        activate(st,false,1);
        // removes current records; old orphan generations are also deleted below
        cleanLegacyEncrypted();

        try{
            cleanAllLegacyPlainAfterReset();
        }
        catch(...){
            lastError=L"기존 평문 레지스트리 정리 실패";
        }
        try{
            for(const auto& e:fs::directory_iterator(root)){
                auto name=e.path().filename().wstring();
                if(validToken(name)&&name!=generation&&!removeGeneration(name))lastError=L"이전 저장소 정리 실패";
            }
        }
        catch(...){
            lastError=L"이전 저장소 정리 실패";
        }
        // The empty generation has already been committed. Report residual cleanup as a warning, not as a failed reset.
    });
}
bool HybridReadCiphertext(const std::wstring& master,const HybridEntry& entry,HybridField field,seal::Ciphertext& output,bool* rejected){
    return guarded([&]{
        checkActive();
        require(encrypted&&!generation.empty(),L"암호화 저장소 없음");
        Secret rk;
        authenticate(master,rk,rejected);
        OperationKeys s(rk.b);
        size_t i=static_cast<size_t>(field);
        require(i<3,L"잘못된 HE 필드");
        auto f=authenticatedFields(s,generation,entry.fileToken);
        sealLoad(s,f[i],output);
    });
}
std::unique_ptr<seal::SEALContext> HybridContext(){
    // Caller owns a public-parameters-only context; no operation keys escape.
    std::unique_ptr<seal::SEALContext> result;
    if(!guarded([&]{ result=publicContext(); })) return nullptr;
    return result;
}

bool HybridEncodeTextQuery(const std::wstring& text,seal::Plaintext& output){

    return guarded([&]{

        checkActive();
        require(encrypted&&!generation.empty(),L"암호화 저장소 없음");
        auto ctx=publicContext();
        seal::CKKSEncoder encoder(*ctx);

        require(text.size()<=MaxText&&text.find(L'\0')==std::wstring::npos,L"검색어 길이/형식 오류");

        std::vector<double> v(MaxText+1);
        WipeDoubles wipe{
            v
        };
        v[0]=static_cast<double>(text.size());

        for(size_t i=0;i<text.size();++i)v[i+1]=static_cast<uint16_t>(text[i]);

        encoder.encode(v,Scale,output,seal::MemoryPoolHandle::New(true));

    });

}
