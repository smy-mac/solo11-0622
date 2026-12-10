"""Independent whole-buffer CBOR codec for the handoff subset (test fixtures)."""


def dumps(value):
    out = bytearray()

    def head(major, arg):
        base = major << 5
        if arg < 24:
            out.append(base | arg)
        elif arg < 256:
            out.extend(bytes((base | 24, arg)))
        elif arg < 65536:
            out.append(base | 25)
            out.extend(arg.to_bytes(2, 'big'))
        elif arg < 1 << 32:
            out.append(base | 26)
            out.extend(arg.to_bytes(4, 'big'))
        else:
            out.append(base | 27)
            out.extend(arg.to_bytes(8, 'big'))

    def emit(item):
        if item is None:
            out.append(0xf6)
        elif type(item) is bool:
            out.append(0xf5 if item else 0xf4)
        elif type(item) is int:
            if not -(1 << 63) <= item < 1 << 63:
                raise ValueError('int')
            if item >= 0:
                head(0, item)
            else:
                head(1, -1 - item)
        elif type(item) is bytes:
            head(2, len(item))
            out.extend(item)
        elif type(item) is str:
            raw = item.encode('utf-8')
            head(3, len(raw))
            out.extend(raw)
        elif type(item) is list:
            head(4, len(item))
            for child in item:
                emit(child)
        elif type(item) is dict:
            head(5, len(item))
            for key in sorted(item, key=lambda k: k.encode('utf-8')):
                if type(key) is not str:
                    raise ValueError('key')
                emit(key)
                emit(item[key])
        else:
            raise ValueError('type')

    emit(value)
    return bytes(out)


def loads(data):
    position = 0

    def take(count):
        nonlocal position
        if len(data) - position < count:
            raise ValueError('truncated')
        part = data[position:position + count]
        position += count
        return part

    def argument(info):
        if info < 24:
            return info
        if info > 27:
            raise ValueError('type')
        width = 1 << (info - 24)
        value = int.from_bytes(take(width), 'big')
        if value < (24, 256, 65536, 1 << 32)[info - 24]:
            raise ValueError('nonminimal')
        return value

    def item():
        initial = take(1)[0]
        major, info = initial >> 5, initial & 31
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info == 22:
                return None
            raise ValueError('type')
        if major == 6:
            raise ValueError('type')
        value = argument(info)
        if major == 0:
            if value >= 1 << 63:
                raise ValueError('int')
            return value
        if major == 1:
            if value >= 1 << 63:
                raise ValueError('int')
            return -1 - value
        if major in (2, 3):
            raw = take(value)
            return raw if major == 2 else raw.decode('utf-8')
        if major == 4:
            return [item() for _ in range(value)]
        result = {}
        previous = None
        for _ in range(value):
            initial = take(1)[0]
            if initial >> 5 != 3:
                raise ValueError('key')
            raw = take(argument(initial & 31))
            if previous is not None and raw <= previous:
                raise ValueError('order')
            previous = raw
            result[raw.decode('utf-8')] = item()
        return result

    result = item()
    if position != len(data):
        raise ValueError('trailing')
    return result
