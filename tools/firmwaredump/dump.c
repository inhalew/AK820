#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <poll.h>
#include <time.h>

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

int readfile(const char *path, char *target, int size)
{
    FILE *input;
    size_t len;

    if (size < 2)
        return 0;
    input = fopen(path, "r");
    if (!input)
        return 0;
    len = fread(target, 1, size - 1, input);
    fclose(input);
    target[len] = '\0';
    return len > 0;
}

int findhome(char *home, int size)
{
    const char *name;
    const char *value;
    struct passwd *entry;

    name = getenv("SUDO_USER");
    if (name)
    {
        entry = getpwnam(name);
        if (entry && entry->pw_dir)
        {
            snprintf(home, size, "%s", entry->pw_dir);
            return 1;
        }
    }
    value = getenv("HOME");
    if (value)
    {
        snprintf(home, size, "%s", value);
        return 1;
    }
    entry = getpwuid(getuid());
    if (entry && entry->pw_dir)
    {
        snprintf(home, size, "%s", entry->pw_dir);
        return 1;
    }
    return 0;
}

int finddevice(char *path, int size)
{
    DIR *dir;
    struct dirent *entry;
    const char *base = "/sys/class/hidraw";
    char info[1024];
    char full[512];
    char resolved[512];

    dir = opendir(base);
    if (!dir)
        return 0;
    while ((entry = readdir(dir)) != NULL)
    {
        if (strncmp(entry->d_name, "hidraw", 6) != 0)
            continue;
        snprintf(full, sizeof(full), "%s/%s/device/uevent", base, entry->d_name);
        if (!readfile(full, info, sizeof(info)))
            continue;
        if (!strstr(info, "0000320F:0000505B"))
            continue;
        snprintf(full, sizeof(full), "%s/%s/device", base, entry->d_name);
        if (!realpath(full, resolved))
            continue;
        if (!strstr(resolved, ":1.1/"))
            continue;
        snprintf(path, size, "/dev/%s", entry->d_name);
        closedir(dir);
        return 1;
    }
    closedir(dir);
    return 0;
}

int findversion(char *version, int size)
{
    DIR *dir;
    struct dirent *entry;
    const char *base = "/sys/bus/usb/devices";
    char path[384];
    char vendor[16];
    char product[16];
    char raw[16];
    char major[3];

    dir = opendir(base);
    if (!dir)
        return 0;
    while ((entry = readdir(dir)) != NULL)
    {
        if (entry->d_name[0] == '.')
            continue;
        snprintf(path, sizeof(path), "%s/%s/idVendor", base, entry->d_name);
        if (!readtext(path, vendor, sizeof(vendor)) || strcmp(vendor, "320f") != 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s/idProduct", base, entry->d_name);
        if (!readtext(path, product, sizeof(product)) || strcmp(product, "505b") != 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s/bcdDevice", base, entry->d_name);
        if (!readtext(path, raw, sizeof(raw)) || strlen(raw) < 4)
            continue;
        major[0] = raw[0];
        major[1] = raw[1];
        major[2] = '\0';
        snprintf(version, size, "%d.%c%c", (int)strtol(major, NULL, 16), raw[2], raw[3]);
        closedir(dir);
        return 1;
    }
    closedir(dir);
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
    char home[256];
    char folder[512];
    char devicepath[128];
    char stamp[32];
    char version[16];
    char path[640];
    long moment;
    struct tm *calendar;
    FILE *output;
    int device;
    int address;
    int offset;

    if (!findhome(home, sizeof(home)))
        return 1;
    snprintf(folder, sizeof(folder), "%s/projects/AK820L", home);

    if (!finddevice(devicepath, sizeof(devicepath)))
        return 1;
    moment = time(NULL);
    calendar = localtime(&moment);
    if (!calendar)
        return 1;
    strftime(stamp, sizeof(stamp), "%Y-%m-%d", calendar);
    if (!findversion(version, sizeof(version)))
        return 1;
    snprintf(path, sizeof(path), "%s/firmware-%s-%s.bin", folder, version, stamp);

    device = open(devicepath, O_RDWR);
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
