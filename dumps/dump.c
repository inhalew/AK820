#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <poll.h>
#include <time.h>
#include <stdlib.h>

static unsigned char data[65536];

int readtext(const char *path, char *target, int size)
{
    FILE *input;
    int len;

    if (size < 2)
        return 0;
    input = fopen(path, "r");
    if (!input)
        return 0;
    if (!fgets(target, size, input))
    {
        fclose(input);
        return 0;
    }
    fclose(input);
    len = strlen(target);
    while (len > 0 && (target[len - 1] == '\n' || target[len - 1] == '\r'))
        target[--len] = '\0';
    return 1;
}

int findversion(char *version, int size)
{
    const char *base = "/sys/bus/usb/devices";
    char path[384];
    char vendor[16];
    char product[16];
    char raw[16];
    char major[3];
    int bus;
    int port;

    for (bus = 1; bus < 5; bus++)
    {
        for (port = 1; port < 10; port++)
        {
            snprintf(path, sizeof(path), "%s/%d-%d/idVendor", base, bus, port);
            if (!readtext(path, vendor, sizeof(vendor)) || strcmp(vendor, "320f") != 0)
                continue;
            snprintf(path, sizeof(path), "%s/%d-%d/idProduct", base, bus, port);
            if (!readtext(path, product, sizeof(product)) || strcmp(product, "505b") != 0)
                continue;
            snprintf(path, sizeof(path), "%s/%d-%d/bcdDevice", base, bus, port);
            if (!readtext(path, raw, sizeof(raw)) || strlen(raw) < 4)
                continue;
            major[0] = raw[0];
            major[1] = raw[1];
            major[2] = '\0';
            snprintf(version, size, "%d.%c%c", (int)strtol(major, NULL, 16), raw[2], raw[3]);
            return 1;
        }
    }
    return 0;
}

void drain(int device)
{
    struct pollfd ready;
    char buffer[64];

    for (;;)
    {
        ready.fd = device;
        ready.events = POLLIN;
        ready.revents = 0;
        if (poll(&ready, 1, 0) <= 0)
            break;
        if (read(device, buffer, sizeof(buffer)) <= 0)
            break;
    }
}

int readchunk(int device, int address, int count, unsigned char *target)
{
    unsigned char request[64];
    unsigned char reply[64];
    int offset = (address - 0x7077) & 0xffff;
    int sum = 0;
    int attempt;
    int waited;
    int i;

    memset(request, 0, sizeof(request));
    request[0] = 4;
    request[3] = 7;
    request[4] = count;
    request[5] = offset & 0xff;
    request[6] = (offset >> 8) & 0xff;
    for (i = 3; i < 64; i++)
        sum += request[i];
    request[1] = sum & 0xff;
    request[2] = (sum >> 8) & 0xff;

    for (attempt = 0; attempt < 3; attempt++)
    {
        drain(device);
        if (write(device, request, 64) != 64)
            return 0;
        for (waited = 0; waited < 10; waited++)
        {
            struct pollfd ready;
            int len;

            ready.fd = device;
            ready.events = POLLIN;
            ready.revents = 0;
            if (poll(&ready, 1, 200) <= 0)
                continue;
            len = read(device, reply, 64);
            if (len == 64 && reply[0] == 4 && memcmp(&reply[3], &request[3], 4) == 0)
            {
                if (reply[7] != 0)
                    return 0;
                memcpy(target, &reply[8], count);
                return 1;
            }
        }
    }
    return 0;
}

int main(void)
{
    const char *devicepath = "/dev/hidraw2";
    const char *folder = "/home/cubbe/projects/AK820L";
    char stamp[32];
    char version[16];
    char path[256];
    long moment;
    struct tm *calendar;
    FILE *output;
    int device;
    int address;
    int offset;

    mkdir(folder, 0755);
    moment = time(NULL);
    calendar = localtime(&moment);
    if (!calendar)
        return 1;
    strftime(stamp, sizeof(stamp), "%Y-%m-%d", calendar);
    if (!findversion(version, sizeof(version)))
        return 1;
    snprintf(path, sizeof(path), "%s/firmware-%s-%s.bin", folder, version, stamp);

    device = open(devicepath, 2);
    if (device < 0)
        return 1;

    for (address = 0; address < 65536; address += 1024)
    {
        for (offset = 0; offset < 1024; offset += 24)
        {
            int count = 1024 - offset;

            if (count > 24)
                count = 24;
            if (!readchunk(device, address + offset, count, data + address + offset))
            {
                close(device);
                return 1;
            }
        }
        printf("%d/65536\n", address + 1024);
    }
    close(device);

    output = fopen(path, "wb");
    if (!output)
        return 1;
    if (fwrite(data, 1, sizeof(data), output) != sizeof(data))
    {
        fclose(output);
        return 1;
    }
    fclose(output);
    printf("%s\n", path);
    return 0;
}
