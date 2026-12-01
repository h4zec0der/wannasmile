#include "recover.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <system_error>

#include "aes.h"

namespace fs = std::filesystem;

void openRead(std::ifstream& in, const fs::path& path)
{
#ifdef _WIN32
    in.open(path.wstring().c_str(), std::ios::binary);
#else
    in.open(path.string().c_str(), std::ios::binary);
#endif
}

void openWrite(std::ofstream& out, const fs::path& path)
{
#ifdef _WIN32
    out.open(path.wstring().c_str(), std::ios::binary);
#else
    out.open(path.string().c_str(), std::ios::binary);
#endif
}

namespace {

const char kWncMagic[8] = { 'W', 'A', 'N', 'A', 'C', 'R', 'Y', '!' };

uint32_t readLe32(const unsigned char* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

std::wstring lowerCopy(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

std::vector<unsigned char> stripPadding(const std::vector<unsigned char>& data)
{
    if (data.size() < 16)
        return data;
    size_t pad = data.back();
    if (pad >= 1 && pad <= 16 && data.size() >= pad) {
        bool consistent = true;
        for (size_t i = 0; i < pad; i++) {
            if (data[data.size() - 1 - i] != pad)
                consistent = false;
        }
        if (consistent)
            return std::vector<unsigned char>(data.begin(), data.end() - pad);
    }
    return data;
}

bool looksLikeText(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> body = stripPadding(data);
    if (body.size() < 8)
        return false;

    size_t printable = 0;
    size_t control = 0;
    for (unsigned char c : body) {
        if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7e) || c >= 0x80)
            printable++;
        else
            control++;
    }

    if (control * 100 > body.size() * 5)
        return false;
    return printable * 100 >= body.size() * 92;
}

struct Marker {
    const char* sig;
    size_t len;
    size_t offset;
    const char* name;
    bool trailer;
};

const Marker kMarkers[] = {
    { "MZ", 2, 0, "PE executable", false },
    { "PK\003\004", 4, 0, "ZIP/OOXML", true },
    { "%PDF-", 5, 0, "PDF", true },
    { "\x89PNG\r\n\x1a\n", 8, 0, "PNG", true },
    { "\xff\xd8\xff", 3, 0, "JPEG", true },
    { "GIF87a", 6, 0, "GIF", false },
    { "GIF89a", 6, 0, "GIF", false },
    { "RIFF", 4, 0, "RIFF media", false },
    { "OggS", 4, 0, "Ogg", false },
    { "ID3", 3, 0, "MP3", false },
    { "fLaC", 4, 0, "FLAC", false },
    { "SQLite format 3", 15, 0, "SQLite database", false },
    { "Rar!", 4, 0, "RAR", false },
    { "7z\xbc\xaf\x27\x1c", 6, 0, "7-Zip", false },
    { "BZh", 3, 0, "bzip2", false },
    { "\x1f\x8b", 2, 0, "gzip", false },
    { "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8, 0, "OLE2 document", false },
    { "II*\000", 4, 0, "TIFF", false },
    { "MM\000*", 4, 0, "TIFF", false },
    { "BM", 2, 0, "BMP", false },
    { "\000\000\001\000", 4, 0, "ICO", false },
    { "{\\rtf", 5, 0, "RTF", false },
    { "<?xml", 5, 0, "XML", false },
    { "<!DOCTYPE", 9, 0, "HTML", false },
    { "<html", 5, 0, "HTML", false },
    { "ftyp", 4, 4, "MP4", false },
};

bool hasMarker(const std::vector<unsigned char>& head, const Marker& m)
{
    if (head.size() < m.offset + m.len)
        return false;
    return std::memcmp(head.data() + m.offset, m.sig, m.len) == 0;
}

int sniffScore(const std::vector<unsigned char>& head, std::string& kind, bool& trailer)
{
    for (const Marker& m : kMarkers) {
        if (hasMarker(head, m)) {
            kind = m.name;
            trailer = m.trailer;
            return 100;
        }
    }
    if (head.size() >= 32 && head[1] == 0 && head[3] == 0 && head[5] == 0) {
        size_t zeros = 0;
        for (size_t i = 1; i < head.size(); i += 2)
            if (head[i] == 0)
                zeros++;
        if (zeros * 4 >= head.size() / 2) {
            kind = "UTF-16 text";
            trailer = false;
            return 80;
        }
    }
    if (looksLikeText(head)) {
        kind = "text";
        trailer = false;
        return 70;
    }
    kind = "no signature";
    trailer = false;
    return 0;
}

bool trailerMatches(const std::vector<unsigned char>& tail, const std::string& kind)
{
    if (tail.empty())
        return false;
    auto contains = [&](const char* needle, size_t len) {
        return std::search(tail.begin(), tail.end(), needle, needle + len) != tail.end();
    };
    if (kind == "ZIP/OOXML")
        return contains("PK\005\006", 4);
    if (kind == "PDF")
        return contains("%%EOF", 5);
    if (kind == "PNG")
        return contains("IEND", 4);
    if (kind == "JPEG") {
        size_t i = tail.size();
        while (i > 0 && tail[i - 1] == 0)
            i--;
        return i >= 2 && tail[i - 1] == 0xd9 && tail[i - 2] == 0xff;
    }
    return false;
}

std::vector<unsigned char> rsaDecryptRaw(const std::vector<unsigned char>& ct, const RsaKey& key, bool littleEndian)
{
    size_t k = (key.n.bitLength() + 7) / 8;
    if (k == 0 || ct.size() < 8)
        return {};
    std::vector<unsigned char> block = ct;
    if (block.size() > k)
        block.resize(k);
    else if (block.size() < k)
        block.resize(k, 0);

    Big c = Big::fromBytes(block.data(), block.size(), littleEndian);
    if (Big::cmp(c, key.n) >= 0)
        return {};
    Big m = Big::powMod(c, key.d, key.n);
    return m.toBytes(k, littleEndian);
}

bool pkcs1Unpad(const std::vector<unsigned char>& block, std::vector<unsigned char>& out)
{
    if (block.size() < 11 || block[0] != 0x00 || block[1] != 0x02)
        return false;
    size_t sep = 0;
    for (size_t i = 2; i < block.size(); i++) {
        if (block[i] == 0x00) {
            sep = i;
            break;
        }
    }
    if (sep < 10)
        return false;
    out.assign(block.begin() + sep + 1, block.end());
    return !out.empty();
}

std::vector<AesCandidate> aesCandidates(const RsaKey& key, const std::vector<unsigned char>& keyBlob)
{
    std::vector<AesCandidate> out;
    for (int order = 0; order < 2; order++) {
        bool le = order == 1;
        std::vector<unsigned char> block = rsaDecryptRaw(keyBlob, key, le);
        if (block.empty())
            continue;

        std::vector<unsigned char> msg;
        if (pkcs1Unpad(block, msg)) {
            if (msg.size() == 16) {
                out.push_back(AesCandidate{ msg, true });
            } else if (msg.size() == 24 || msg.size() == 32) {
                out.push_back(AesCandidate{ std::vector<unsigned char>(msg.begin(), msg.begin() + 16), false });
            } else if (msg.size() > 16) {
                out.push_back(AesCandidate{ std::vector<unsigned char>(msg.end() - 16, msg.end()), false });
                out.push_back(AesCandidate{ std::vector<unsigned char>(msg.begin(), msg.begin() + 16), false });
            }
        }
        if (block.size() >= 16) {
            out.push_back(AesCandidate{ std::vector<unsigned char>(block.end() - 16, block.end()), false });
            out.push_back(AesCandidate{ std::vector<unsigned char>(block.begin(), block.begin() + 16), false });
        }
        if (block.size() >= 32)
            out.push_back(AesCandidate{ std::vector<unsigned char>(block.begin() + 16, block.begin() + 32), false });
    }

    std::vector<AesCandidate> uniq;
    for (auto& k : out) {
        bool seen = false;
        for (auto& u : uniq)
            if (u.key == k.key)
                seen = true;
        if (!seen)
            uniq.push_back(k);
    }
    return uniq;
}

void decryptBlocks(const std::vector<unsigned char>& aesKey, unsigned char* data, size_t len,
                   bool cbc, const unsigned char* iv = nullptr)
{
    Aes128 aes;
    aes.setKey(aesKey.data());
    unsigned char prev[16] = { 0 };
    if (iv)
        std::memcpy(prev, iv, 16);
    unsigned char out[16];
    for (size_t off = 0; off + 16 <= len; off += 16) {
        unsigned char cur[16];
        std::memcpy(cur, data + off, 16);
        aes.decryptBlock(cur, out);
        if (cbc) {
            for (int i = 0; i < 16; i++)
                out[i] ^= prev[i];
            std::memcpy(prev, cur, 16);
        }
        std::memcpy(data + off, out, 16);
    }
}

struct Header {
    uint32_t keyLen = 0;
    uint64_t ctOffset = 0;
    uint64_t ctLen = 0;
    std::vector<unsigned char> keyBlob;
};

bool readHeader(const fs::path& file, Header& h)
{
    std::error_code ec;
    uint64_t size = (uint64_t)fs::file_size(file, ec);
    if (ec)
        return false;

    std::ifstream in;
    openRead(in, file);
    if (!in)
        return false;
    unsigned char head[12];
    in.read((char*)head, 12);
    if (in.gcount() != 12)
        return false;
    if (std::memcmp(head, kWncMagic, 8) != 0)
        return false;

    h.keyLen = readLe32(head + 8);
    if (h.keyLen < 16 || h.keyLen > 4096 || 12ull + h.keyLen > size)
        return false;

    h.keyBlob.resize(h.keyLen);
    in.read((char*)h.keyBlob.data(), (std::streamsize)h.keyLen);
    if ((uint32_t)in.gcount() != h.keyLen)
        return false;

    h.ctOffset = 12ull + h.keyLen;
    h.ctLen = size - h.ctOffset;
    return true;
}

}

bool RsaKey::valid() const
{
    if (n.isZero() || d.isZero() || e.isZero())
        return false;
    if (!p.isZero() && !q.isZero() && Big::cmp(Big::mul(p, q), n) != 0)
        return false;

    Big probe(0x1234567);
    if (Big::cmp(probe, n) >= 0)
        return false;
    Big back = Big::powMod(Big::powMod(probe, e, n), d, n);
    return Big::cmp(back, probe) == 0;
}

int RsaKey::bits() const
{
    return (int)n.bitLength();
}

bool parsePublicBlob(const std::vector<unsigned char>& blob, Big& n, Big& e)
{
    size_t magic = std::string::npos;
    for (size_t i = 0; i + 4 <= blob.size(); i++) {
        if (blob[i] == 'R' && blob[i + 1] == 'S' && blob[i + 2] == 'A' && blob[i + 3] == '1') {
            magic = i;
            break;
        }
    }
    if (magic == std::string::npos || magic + 8 > blob.size())
        return false;

    uint32_t bits = readLe32(&blob[magic + 4]);
    uint32_t exp = readLe32(&blob[magic + 8]);
    if (bits < 256 || bits > 8192 || bits % 8 != 0)
        return false;

    size_t offset = magic + 12;
    if (offset + bits / 8 > blob.size())
        return false;

    n = Big::fromBytes(&blob[offset], bits / 8, true);
    e = Big(exp ? exp : 65537);
    return !n.isZero();
}

bool parsePrivateBlob(const std::vector<unsigned char>& blob, RsaKey& key)
{
    size_t magic = std::string::npos;
    for (size_t i = 0; i + 4 <= blob.size(); i++) {
        if (blob[i] == 'R' && blob[i + 1] == 'S' && blob[i + 2] == 'A' && blob[i + 3] == '2') {
            magic = i;
            break;
        }
    }
    if (magic == std::string::npos || magic + 8 > blob.size())
        return false;

    uint32_t bits = readLe32(&blob[magic + 4]);
    uint32_t exp = readLe32(&blob[magic + 8]);
    if (bits < 512 || bits > 8192 || bits % 16 != 0)
        return false;

    size_t full = bits / 8;
    size_t half = full / 2;
    size_t offset = magic + 12;
    if (offset + full + half * 5 + full > blob.size())
        return false;

    const unsigned char* p = &blob[offset];
    key.n = Big::fromBytes(p, full, true);
    p += full;
    key.p = Big::fromBytes(p, half, true);
    p += half;
    key.q = Big::fromBytes(p, half, true);
    p += half;
    p += half;
    p += half;
    p += half;
    key.d = Big::fromBytes(p, full, true);
    key.e = Big(exp ? exp : 65537);
    key.source = "private key blob";
    return !key.d.isZero();
}

bool makeKeyFromPrimes(const Big& p, const Big& q, const Big& e, RsaKey& key)
{
    if (p.isZero() || q.isZero())
        return false;
    key.n = Big::mul(p, q);
    key.e = e;
    key.p = p;
    key.q = q;
    Big phi = Big::mul(Big::subSmall(p, 1), Big::subSmall(q, 1));
    try {
        key.d = Big::modInverse(e, phi);
    } catch (const std::exception&) {
        return false;
    }
    return key.valid();
}

static uint32_t powModSmall(uint32_t base, uint32_t exp, uint32_t mod)
{
    uint32_t acc = 1;
    base %= mod;
    while (exp) {
        if (exp & 1)
            acc = (uint32_t)((uint64_t)acc * base % mod);
        base = (uint32_t)((uint64_t)base * base % mod);
        exp >>= 1;
    }
    return acc;
}

static bool couldBeSquare(const Big& value)
{
    static const uint32_t primes[] = { 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53 };
    for (uint32_t prime : primes) {
        uint32_t residue = value.modSmall(prime);
        if (residue == 0)
            continue;
        if (powModSmall(residue, (prime - 1) / 2, prime) != 1)
            return false;
    }
    return true;
}

bool fermatFactor(const Big& n, uint64_t maxIter, Big& p, Big& q,
                  void (*progress)(uint64_t, uint64_t))
{
    if (n.isZero())
        return false;
    if (!n.isOdd()) {
        q = Big(2);
        p = Big::divSmall(n, 2);
        return Big::cmp(Big::mul(p, q), n) == 0;
    }

    Big a = Big::isqrt(n);
    if (Big::cmp(Big::mul(a, a), n) < 0)
        a = Big::addSmall(a, 1);

    Big gap = Big::sub(Big::mul(a, a), n);

    for (uint64_t i = 0; i < maxIter; i++) {
        if (couldBeSquare(gap)) {
            Big root = Big::isqrt(gap);
            if (Big::cmp(Big::mul(root, root), gap) == 0) {
                Big high = Big::add(a, root);
                Big low = Big::sub(a, root);
                if (!low.isZero() && Big::cmp(Big::mul(high, low), n) == 0) {
                    p = high;
                    q = low;
                    return true;
                }
            }
        }

        gap = Big::add(gap, Big::add(Big::shiftLeft(a, 1), Big(1)));
        a = Big::addSmall(a, 1);

        if (progress && (i + 1) % 250000 == 0)
            progress(i + 1, maxIter);
    }
    return false;
}

bool carvePrivateKey(const fs::path& dump, const Big* wantN, RsaKey& key, std::string& where)
{
    std::ifstream in;
    openRead(in, dump);
    if (!in)
        return false;

    const size_t chunk = 4u * 1024u * 1024u;
    const size_t overlap = 4096;
    std::vector<unsigned char> buf(chunk + overlap);
    uint64_t pos = 0;
    size_t carried = 0;

    while (in) {
        in.read((char*)buf.data() + carried, (std::streamsize)chunk);
        size_t got = (size_t)in.gcount();
        if (!got)
            break;
        size_t have = carried + got;

        for (size_t i = 0; i + 4 <= have; i++) {
            if (buf[i] != 'R' || buf[i + 1] != 'S' || buf[i + 2] != 'A' || buf[i + 3] != '2')
                continue;

            size_t start = i >= 8 ? i - 8 : 0;
            size_t avail = have - start;
            if (avail < 64)
                continue;

            std::vector<unsigned char> slice(buf.begin() + start, buf.begin() + start + std::min<size_t>(avail, 8192));
            RsaKey candidate;
            if (!parsePrivateBlob(slice, candidate))
                continue;
            if (wantN && Big::cmp(candidate.n, *wantN) != 0)
                continue;
            if (!candidate.valid())
                continue;

            key = candidate;
            char text[64];
            std::snprintf(text, sizeof(text), "memory offset 0x%llx", (unsigned long long)(pos + start));
            where = text;
            return true;
        }

        carried = have < overlap ? have : overlap;
        std::memmove(buf.data(), buf.data() + have - carried, carried);
        pos += have - carried;
    }
    return false;
}

bool keyFitsAny(const std::vector<fs::path>& files, const RsaKey& key)
{
    size_t checked = 0;
    for (const fs::path& file : files) {
        if (checked++ >= 4)
            break;
        Header header;
        if (!readHeader(file, header))
            continue;
        for (const AesCandidate& candidate : aesCandidates(key, header.keyBlob)) {
            if (candidate.verified)
                return true;
        }
    }
    return false;
}

bool hasEncryptedSuffix(const fs::path& file)
{
    std::wstring low = file.filename().wstring();
    for (wchar_t& c : low)
        c = (wchar_t)towlower(c);
    const wchar_t* suffixes[] = { L".wncryt", L".wncry", L".wcry" };
    for (const wchar_t* s : suffixes) {
        size_t len = wcslen(s);
        if (low.size() > len && low.compare(low.size() - len, len, s) == 0)
            return true;
    }
    return false;
}

bool isWannacryFile(const fs::path& file)
{
    Header h;
    if (readHeader(file, h))
        return true;
    return hasEncryptedSuffix(file);
}

std::wstring originalName(const std::wstring& name)
{
    std::wstring low = name;
    for (wchar_t& c : low)
        c = (wchar_t)towlower(c);
    const wchar_t* suffixes[] = { L".wncryt", L".wncry", L".wcry" };
    for (const wchar_t* s : suffixes) {
        size_t len = wcslen(s);
        if (low.size() > len && low.compare(low.size() - len, len, s) == 0)
            return name.substr(0, name.size() - len);
    }
    return name + L".decrypted";
}

ScanResult scanTree(const fs::path& root)
{
    ScanResult result;
    std::error_code ec;
    if (fs::is_regular_file(root, ec)) {
        if (isWannacryFile(root)) {
            result.encrypted.push_back(root);
            result.encBytes += (uint64_t)fs::file_size(root, ec);
        }
        return result;
    }
    if (!fs::is_directory(root, ec))
        return result;

    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec)
            break;
        std::error_code fec;
        if (!it->is_regular_file(fec))
            continue;

        fs::path path = it->path();
        std::wstring name = lowerCopy(path.filename().wstring());

        auto endsWith = [&](const wchar_t* suffix) {
            size_t len = wcslen(suffix);
            return name.size() > len && name.compare(name.size() - len, len, suffix) == 0;
        };
        if (name == L"00000000.pky" || endsWith(L".pky"))
            result.pky.push_back(path);
        else if (endsWith(L".dky"))
            result.dky.push_back(path);
        else if (endsWith(L".eky"))
            result.eky.push_back(path);

        if (isWannacryFile(path)) {
            result.encrypted.push_back(path);
            result.encBytes += (uint64_t)fs::file_size(path, fec);
        }
    }
    return result;
}

DecryptOutcome decryptFile(const fs::path& file, const RsaKey& key, const fs::path& outRoot,
                           const fs::path& relativeDir, bool force)
{
    DecryptOutcome outcome;

    Header header;
    if (!readHeader(file, header)) {
        outcome.reason = "not a WANACRY container";
        return outcome;
    }

    std::vector<AesCandidate> keys = aesCandidates(key, header.keyBlob);
    if (keys.empty()) {
        outcome.reason = "key blob rejected by this RSA key";
        return outcome;
    }

    struct Choice {
        std::vector<unsigned char> aesKey;
        bool cbc = true;
        int score = 0;
        bool trailer = false;
        bool verified = false;
        bool padded = false;
        std::string kind;
    };

    std::vector<Choice> choices;
    std::ifstream in;
    openRead(in, file);
    if (!in) {
        outcome.reason = "cannot open file";
        return outcome;
    }

    std::vector<unsigned char> head;
    std::vector<unsigned char> tail;

    {
        size_t want = (size_t)std::min<uint64_t>(header.ctLen, 4096);
        head.resize(want);
        in.seekg((std::streamoff)header.ctOffset, std::ios::beg);
        in.read((char*)head.data(), (std::streamsize)want);
        head.resize((size_t)in.gcount());
    }
    if (header.ctLen > 4096) {
        uint64_t want = std::min<uint64_t>(header.ctLen - 16, 4096);
        want -= want % 16;
        uint64_t start = header.ctLen - want;
        tail.resize(want + 16);
        in.seekg((std::streamoff)(header.ctOffset + start - 16), std::ios::beg);
        in.read((char*)tail.data(), (std::streamsize)(want + 16));
        tail.resize((size_t)in.gcount());
    }

    auto paddingOk = [&](const std::vector<unsigned char>& candidateKey, bool cbc) -> bool {
        if (header.ctLen < 16 || header.ctLen % 16 != 0)
            return false;
        size_t back = header.ctLen >= 32 ? 32 : 16;
        std::vector<unsigned char> buf(back);
        in.clear();
        in.seekg((std::streamoff)(header.ctOffset + header.ctLen - back), std::ios::beg);
        in.read((char*)buf.data(), (std::streamsize)back);
        if ((size_t)in.gcount() != back)
            return false;

        unsigned char last[16];
        unsigned char chain[16] = { 0 };
        std::memcpy(last, buf.data() + back - 16, 16);
        if (back == 32)
            std::memcpy(chain, buf.data(), 16);

        Aes128 aes;
        aes.setKey(candidateKey.data());
        unsigned char plain[16];
        aes.decryptBlock(last, plain);
        if (cbc) {
            for (int i = 0; i < 16; i++)
                plain[i] ^= chain[i];
        }
        unsigned char pad = plain[15];
        if (pad < 1 || pad > 16)
            return false;
        for (int i = 0; i < pad; i++)
            if (plain[15 - i] != pad)
                return false;
        return true;
    };

    for (auto& candidate : keys) {
        for (int mode = 0; mode < 2; mode++) {
            bool cbc = mode == 0;
            std::vector<unsigned char> probe = head;
            decryptBlocks(candidate.key, probe.data(), probe.size(), cbc);

            std::string kind;
            bool trailerNeeded = false;
            int score = sniffScore(probe, kind, trailerNeeded);
            if (score == 0 && !candidate.verified)
                continue;
            if (score == 0)
                kind = "raw data";

            bool trailer = false;
            if (trailerNeeded && tail.size() > 16) {
                std::vector<unsigned char> t(tail.begin() + 16, tail.end());
                decryptBlocks(candidate.key, t.data(), t.size(), cbc, &tail[0]);
                trailer = trailerMatches(t, kind);
            }

            Choice c;
            c.aesKey = candidate.key;
            c.cbc = cbc;
            c.score = score;
            c.trailer = trailer;
            c.verified = candidate.verified;
            c.padded = paddingOk(candidate.key, cbc);
            c.kind = kind;
            choices.push_back(c);
        }
    }

    if (choices.empty()) {
        outcome.reason = "no candidate plaintext looked like a real file";
        return outcome;
    }

    std::sort(choices.begin(), choices.end(), [](const Choice& a, const Choice& b) {
        if (a.trailer != b.trailer)
            return a.trailer;
        if (a.padded != b.padded)
            return a.padded;
        if (a.verified != b.verified)
            return a.verified;
        if (a.score != b.score)
            return a.score > b.score;
        return a.cbc && !b.cbc;
    });

    Choice best = choices.front();
    if (best.score < 70 && !best.verified && !force) {
        outcome.reason = "plaintext not recognised, use --force to keep the raw output";
        outcome.score = best.score;
        outcome.kind = best.kind;
        return outcome;
    }

    fs::path target = outRoot / relativeDir / originalName(file.filename().wstring());
    std::error_code ec;
    fs::create_directories(target.parent_path(), ec);

    in.clear();
    in.seekg((std::streamoff)header.ctOffset, std::ios::beg);
    std::ofstream out;
    openWrite(out, target);
    if (!out) {
        outcome.reason = "cannot create output file";
        return outcome;
    }

    const size_t blockSize = 1024u * 1024u;
    const size_t chunk = blockSize - (blockSize % 16);
    std::vector<unsigned char> buf(chunk);
    unsigned char prev[16] = { 0 };

    while (in) {
        in.read((char*)buf.data(), (std::streamsize)chunk);
        size_t got = (size_t)in.gcount();
        if (!got)
            break;

        size_t usable = got - (got % 16);
        if (usable) {
            Aes128 aes;
            aes.setKey(best.aesKey.data());
            unsigned char decoded[16];
            for (size_t off = 0; off < usable; off += 16) {
                unsigned char cur[16];
                std::memcpy(cur, buf.data() + off, 16);
                aes.decryptBlock(cur, decoded);
                if (best.cbc) {
                    for (int i = 0; i < 16; i++)
                        decoded[i] ^= prev[i];
                    std::memcpy(prev, cur, 16);
                }
                out.write((const char*)decoded, 16);
            }
            outcome.bytes += usable;
        }
        if (usable != got) {
            out.write((const char*)buf.data() + usable, (std::streamsize)(got - usable));
            outcome.bytes += got - usable;
        }
    }
    out.close();

    {
        std::ifstream back;
        openRead(back, target);
        back.seekg(0, std::ios::end);
        std::streamoff size = back.tellg();
        if (size >= 16) {
            back.seekg(size - 16, std::ios::beg);
            unsigned char lastBlock[16];
            back.read((char*)lastBlock, 16);
            if (back.gcount() == 16) {
                unsigned char pad = lastBlock[15];
                if (pad >= 1 && pad <= 16) {
                    bool all = true;
                    for (int i = 0; i < pad; i++)
                        if (lastBlock[15 - i] != pad)
                            all = false;
                    if (all) {
                        std::error_code tec;
                        fs::resize_file(target, (uint64_t)size - pad, tec);
                        if (!tec)
                            outcome.bytes -= pad;
                    }
                }
            }
        }
    }

    outcome.ok = true;
    outcome.partial = header.ctLen % 16 != 0;
    outcome.out = target;
    outcome.mode = best.cbc ? "AES-128-CBC" : "AES-128-ECB";
    outcome.kind = best.kind;
    outcome.score = best.score;
    return outcome;
}
