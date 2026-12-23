// Uses each package once, so that a missing header or library shows when the image is checked.
#include <cstdio>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <turbojpeg.h>
#include <zip.h>

int main() {
    httplib::Server server;
    tjhandle image = tjInitCompress();
    const bool all = server.is_valid() && image && zip_libzip_version() && OpenSSL_version_num()
                     && nlohmann::json::parse("[1]").size() == 1;
    tjDestroy(image);
    std::puts(all ? "packages functional smoke passed" : "a package does not work");
    return all ? 0 : 1;
}
