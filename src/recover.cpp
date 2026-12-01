#include "recover.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <system_error>

#include "aes.h"

namespace fs = std::filesystem;

namespace {

const char kWncMagic[8] = { 'W', 'A', 'N', 'A', 'C', 'R', 'Y', '!' };

uint32_t readLe32(const unsigned char* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

std::vector<unsigned char> readFile(const fs::path& p, size_t limit)
{
    std::ifstream in(p, std::ios::binary);
    std::vector<unsigned char> data;
    if (!in)
        return data;
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    in.seekg(0, std::ios::beg);
    if (size <= 0)
        return data;
    size_t want = (size_t)size;
    if (limit && want > limit)
        want = limit;
    data.resize(want);
    in.read((char*)data.data(), (std::streamsize)want);
    data.resize((size_t)in.gcount());
    return data;
}

std::string lowerCopy(std::string s)
{
    for (char& c : s)
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
    return s;
}

bool looksPrintable(const std::vector<unsigned char>& data)
{
    if (data.empty())
        return false;
    size_t good = 0;
    for (unsigned char c : data) {
        if ((c >= 0x20 && c <= 0x7e) || c == '\r' || c == '\n' || c == '\t' || c >= 0x80)
            good++;
    }
    return good * 100 >= data.size() * 97;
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
    if (looksPrintable(head)) {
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

std::vector<std::vector<unsigned char>> aesCandidates(const RsaKey& key, const std::vector<unsigned char>& keyBlob)
{
    std::vector<std::vector<unsigned char>> out;
    for (int order = 0; order < 2; order++) {
        bool le = order == 1;
        std::vector<unsigned char> block = rsaDecryptRaw(keyBlob, key, le);
        if (block.empty())
            continue;

        std::vector<unsigned char> msg;
        if (pkcs1Unpad(block, msg)) {
            if (msg.size() == 16 || msg.size() == 24 || msg.size() == 32) {
                out.push_back(msg);
            } else if (msg.size() > 16) {
                out.push_back(std::vector<unsigned char>(msg.end() - 16, msg.end()));
                out.push_back(std::vector<unsigned char>(msg.begin(), msg.begin() + 16));
            }
        }
        if (block.size() >= 16) {
            out.push_back(std::vector<unsigned char>(block.end() - 16, block.end()));
            out.push_back(std::vector<unsigned char>(block.begin(), block.begin() + 16));
        }
        if (block.size() >= 32)
            out.push_back(std::vector<unsigned char>(block.begin() + 16, block.begin() + 32));
    }

    std::vector<std::vector<unsigned char>> uniq;
    for (auto& k : out) {
        bool seen = false;
        for (auto& u : uniq)
            if (u == k)
                seen = true;
        if (!seen)
            uniq.push_back(k);
    }
    return uniq;
}

void decryptBlocks(const std::vector<unsigned char>& aesKey, unsigned char* data, size_t len, bool cbc)
{
    Aes128 aes;
    aes.setKey(aesKey.data());
    unsigned char prev[16] = { 0 };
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

    std::ifstream in(file, std::ios::binary);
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
    if (n.isZero() || d.isZero())
        return false;
    if (!p.isZero() && !q.isZero()) {
        if (Big::cmp(Big::mul(p, q), n) != 0)
            return false;
        Big phi = Big::mul(Big::subSmall(p, 1), Big::subSmall(q, 1));
        Big ed = Big::mul(e, d);
        return Big::cmp(Big::mod(ed, phi), Big(1)) == 0;
    }
    Big probe(0x12345678);
    Big check = Big::powMod(Big::powMod(probe, e, n), d, n);
    return Big::cmp(check, Big::mod(probe, n)) == 0;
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

bool fermatFactor(const Big& n, uint64_t maxIter, Big& p, Big& q)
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

    Big b2 = Big::sub(Big::mul(a, a), n);
    Big b = Big::isqrt(b2);

    for (uint64_t i = 0; i < maxIter; i++) {
        if (Big::cmp(Big::mul(b, b), b2) == 0) {
            Big cand = Big::add(a, b);
            Big other = Big::sub(a, b);
            if (!other.isZero() && Big::cmp(Big::mul(cand, other), n) == 0) {
                p = cand;
                q = other;
                return true;
            }
        }

        b2 = Big::add(b2, Big::add(Big::shiftLeft(a, 1), Big(1)));
        a = Big::addSmall(a, 1);

        for (;;) {
            Big next = Big::addSmall(b, 1);
            if (Big::cmp(Big::mul(next, next), b2) <= 0)
                b = next;
            else
                break;
        }
    }
    return false;
}

bool carvePrivateKey(const fs::path& dump, const Big* wantN, RsaKey& key, std::string& where)
{
    std::ifstream in(dump, std::ios::binary);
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

            std::vector<unsigned char> slice(buf.begin() + start, buf.begin() + start + std::min<size_t>(avail, 4096));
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

bool isWannacryFile(const fs::path& file)
{
    Header h;
    return readHeader(file, h);
}

std::string originalName(const std::string& name)
{
    std::string low = lowerCopy(name);
    const char* suffixes[] = { ".wncryt", ".wncry", ".wcry" };
    for (const char* s : suffixes) {
        size_t len = std::strlen(s);
        if (low.size() > len && low.compare(low.size() - len, len, s) == 0)
            return name.substr(0, name.size() - len);
    }
    return name + ".decrypted";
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
        std::string name = lowerCopy(path.filename().string());

        if (name == "00000000.pky" || (name.size() > 4 && name.compare(name.size() - 4, 4, ".pky") == 0))
            result.pky.push_back(path);
        else if (name.size() > 4 && name.compare(name.size() - 4, 4, ".dky") == 0)
            result.dky.push_back(path);
        else if (name.size() > 4 && name.compare(name.size() - 4, 4, ".eky") == 0)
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

    std::vector<std::vector<unsigned char>> keys = aesCandidates(key, header.keyBlob);
    if (keys.empty()) {
        outcome.reason = "key blob rejected by this RSA key";
        return outcome;
    }

    struct Choice {
        std::vector<unsigned char> aesKey;
        bool cbc = true;
        int score = 0;
        bool trailer = false;
        std::string kind;
    };

    std::vector<Choice> choices;
    std::ifstream in(file, std::ios::binary);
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
        size_t want = (size_t)std::min<uint64_t>(header.ctLen, 4096);
        tail.resize(want);
        in.seekg((std::streamoff)(header.ctOffset + header.ctLen - want), std::ios::beg);
        in.read((char*)tail.data(), (std::streamsize)want);
        tail.resize((size_t)in.gcount());
    }

    for (auto& aesKey : keys) {
        for (int mode = 0; mode < 2; mode++) {
            bool cbc = mode == 0;
            std::vector<unsigned char> probe = head;
            decryptBlocks(aesKey, probe.data(), probe.size(), cbc);

            std::string kind;
            bool trailerNeeded = false;
            int score = sniffScore(probe, kind, trailerNeeded);
            if (score == 0)
                continue;

            bool trailer = false;
            if (trailerNeeded && !tail.empty()) {
                std::vector<unsigned char> t = tail;
                decryptBlocks(aesKey, t.data(), t.size(), cbc);
                trailer = trailerMatches(t, kind);
            }

            Choice c;
            c.aesKey = aesKey;
            c.cbc = cbc;
            c.score = score;
            c.trailer = trailer;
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
        return a.score > b.score;
    });

    Choice best = choices.front();
    if (best.score < 70 && !force) {
        outcome.reason = "plaintext not recognised, use --force to keep the raw output";
        outcome.score = best.score;
        outcome.kind = best.kind;
        return outcome;
    }

    fs::path target = outRoot / relativeDir / originalName(file.filename().string());
    std::error_code ec;
    fs::create_directories(target.parent_path(), ec);

    in.clear();
    in.seekg((std::streamoff)header.ctOffset, std::ios::beg);
    std::ofstream out(target, std::ios::binary);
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
        std::ifstream back(target, std::ios::binary);
        back.seekg(0, std::ios::end);
        std::streamoff size = back.tellg();
        if (size > 16) {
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
    outcome.out = target;
    outcome.mode = best.cbc ? "AES-128-CBC" : "AES-128-ECB";
    outcome.kind = best.kind;
    outcome.score = best.score;
    return outcome;
}
