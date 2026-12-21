package com.example.shop.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

public final class CartCodec {

    public Object decode(InputStream cookie) throws IOException, ClassNotFoundException {
        ObjectInputStream input = new ObjectInputStream(cookie);
        return input.readObject();
    }

    public Object decodeFiltered(InputStream cookie) throws IOException, ClassNotFoundException {
        ObjectInputStream input = new ObjectInputStream(cookie);
        input.setObjectInputFilter(
                ObjectInputFilter.Config.createFilter("com.example.shop.core.Cart;java.base/*;!*"));
        return input.readObject();
    }
}
