package org.joychou.RMI;

import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;



public class Server implements Hello {

    private static final String REGISTRY_FILTER_PROPERTY = "sun.rmi.registry.registryFilter";

    public String sayHello() {
        return "Hello Word!";
    }

    public static void main(String args[]) {

        try {
            Server obj = new Server();
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            // Only java.lang.String (the lookup name) may be deserialized by the registry;
            // everything else is rejected, which closes the registry deserialization RCE.
            // Must be set before the registry classes are loaded. An explicit -D value wins.
            if (System.getProperty(REGISTRY_FILTER_PROPERTY) == null) {
                System.setProperty(REGISTRY_FILTER_PROPERTY, "java.lang.String;!*");
            }
            // Bind on the local registry object so no remote deserialization is needed.
            Registry registry = LocateRegistry.createRegistry(1099);
            registry.bind("Hello", stub);
            System.out.println("绑定1099端口成功");
        } catch (Exception e) {
            System.err.println("Server exception: " + e.toString());
            e.printStackTrace();
        }
    }
}

