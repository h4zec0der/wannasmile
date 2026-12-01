#pragma once

#include <cstddef>

class Aes128 {
public:
    void setKey(const unsigned char* key);
    void decryptBlock(const unsigned char* in, unsigned char* out) const;

private:
    unsigned char rk[176];
};
